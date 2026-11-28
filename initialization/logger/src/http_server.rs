use anyhow::Context;
use serde_json::json;
use std::convert::Infallible;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{collections::HashMap, sync::Arc};
use tokio::{
    fs::File,
    io::{AsyncBufReadExt, BufReader},
};
use warp::{http::Method, Filter};

use crate::logging::{log_message, parse_log_line, rotated_path};

// most logs a single history request can ask for
const MAX_HISTORY_OFFSET: usize = 1000;

pub async fn fetch_logs_with_offset(
    enclave_log_file_path: &str,
    log_id: u64,
    offset: usize,
) -> anyhow::Result<Vec<String>> {
    // offset comes straight from the query, do not let it size anything by itself
    let offset = offset.min(MAX_HISTORY_OFFSET);
    let start_log_id = if log_id > offset as u64 {
        log_id - offset as u64
    } else {
        1
    };

    let mut history = History {
        logs: Vec::new(),
        offset,
        start_log_id,
        last_id: 0,
    };

    // open the current file before the rotated one
    // a rotation in between then shows the same file twice, which the ids sort out
    // the other way round the logs of the file that was current would be skipped
    let current = File::open(enclave_log_file_path)
        .await
        .context("http server: failed to open enclave log file")?;
    let current_inode = current.metadata().await.map(|m| m.ino()).ok();
    let mut current = BufReader::new(current).lines();
    let first_line = current.next_line().await?;

    // older logs might be in the rotated file, read it only if they are asked for
    let first_id = first_line
        .as_deref()
        .and_then(parse_log_line)
        .map(|(id, _)| id);
    if first_id.is_none_or(|id| id > start_log_id) {
        if let Ok(rotated) = File::open(rotated_path(enclave_log_file_path)).await {
            if rotated.metadata().await.map(|m| m.ino()).ok() != current_inode {
                let mut rotated = BufReader::new(rotated).lines();
                while let Some(line) = rotated.next_line().await? {
                    if history.add(&line) {
                        return Ok(history.logs);
                    }
                }
            }
        }
    }

    if let Some(line) = first_line {
        if history.add(&line) {
            return Ok(history.logs);
        }
    }
    while let Some(line) = current.next_line().await? {
        if history.add(&line) {
            return Ok(history.logs);
        }
    }

    Ok(history.logs)
}

struct History {
    logs: Vec<String>,
    offset: usize,
    start_log_id: u64,
    // ids only go up, anything at or below this was seen already
    last_id: u64,
}

impl History {
    // returns true once enough logs are collected
    fn add(&mut self, line: &str) -> bool {
        if self.logs.len() >= self.offset {
            return true;
        }
        // skip anything that is not a log line instead of failing the request
        if let Some((id, message)) = parse_log_line(line) {
            if id >= self.start_log_id && id > self.last_id {
                self.logs.push(format!("[{}] {}", id, message));
                self.last_id = id;
            }
        }
        self.logs.len() >= self.offset
    }
}

// id of the first log in a file
async fn first_log_id(path: &str) -> Option<u64> {
    let file = File::open(path).await.ok()?;
    let line = BufReader::new(file).lines().next_line().await.ok()??;
    parse_log_line(&line).map(|(id, _)| id)
}

// sends the logs from start_from on, following the file across rotations
// returns once the receiver is gone
pub async fn follow_logs(
    logs_file: &str,
    script_logs: &str,
    start_from: u64,
    tx: tokio::sync::mpsc::Sender<String>,
) {
    // id of the next log to send
    let mut next_id = start_from;

    // the current file is opened before the rotated one, see fetch_logs_with_offset
    let mut first = File::open(logs_file).await.ok();
    if let Some(current) = &first {
        let current_inode = current.metadata().await.map(|m| m.ino()).ok();
        let needs_rotated = first_log_id(logs_file)
            .await
            .is_none_or(|id| id > next_id);
        if needs_rotated {
            if let Ok(rotated) = File::open(rotated_path(logs_file)).await {
                if rotated.metadata().await.map(|m| m.ino()).ok() != current_inode {
                    let mut rotated = BufReader::new(rotated).lines();
                    while let Ok(Some(line)) = rotated.next_line().await {
                        if let Some((id, _)) = parse_log_line(&line) {
                            if id >= next_id {
                                next_id = id + 1;
                                if tx.send(line).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    loop {
        // Outer loop for retrying on errors and following rotations
        let opened = match first.take() {
            Some(file) => Ok(file),
            None => File::open(logs_file).await,
        };
        match opened {
            Ok(file) => {
                let inode = file.metadata().await.map(|m| m.ino()).ok();
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                // set once the file was moved aside, it is read to its end before switching
                let mut draining = false;

                loop {
                    match reader.read_line(&mut line).await {
                        Ok(0) => {
                            if draining {
                                break; // Break inner loop to open the new file
                            }
                            if has_rotated(logs_file, inode).await {
                                // lines written after the last read are still in the old file
                                draining = true;
                                continue;
                            }
                            if tx.is_closed() {
                                return;
                            }
                            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                        }
                        Ok(_) => {
                            if !line.ends_with('\n') {
                                // rest of the line is not written yet
                                continue;
                            }
                            let trimmed_line = line.trim_end();
                            // skip logs before the start and ones already sent
                            let log_id = parse_log_line(trimmed_line).map(|x| x.0);
                            if log_id.is_none_or(|id| id >= next_id) {
                                if let Some(id) = log_id {
                                    next_id = id + 1;
                                }
                                if !trimmed_line.is_empty()
                                    && tx.send(trimmed_line.to_owned()).await.is_err()
                                {
                                    return;
                                }
                            }
                            line.clear();
                        }
                        Err(e) => {
                            let _ =
                                log_message(script_logs, &format!("Error reading line: {}", e))
                                    .await;
                            break; // Break inner loop to retry
                        }
                    }
                }
            }
            Err(e) => {
                let _ = log_message(script_logs, &format!("Error opening log file: {}", e)).await;
                if tx.is_closed() {
                    return;
                }
                tokio::time::sleep(tokio::time::Duration::from_secs(1)).await; // Wait before retry
            }
        }
    }
}

// the writer moves the log file aside once it is full and starts a new one
async fn has_rotated(path: &str, inode: Option<u64>) -> bool {
    tokio::fs::metadata(path)
        .await
        .map(|m| Some(m.ino()) != inode)
        .unwrap_or(false)
}

pub fn create_routes(
    enclave_logs: String,
    script_logs: String,
    log_counter: Arc<AtomicU64>,
) -> impl Filter<Extract = impl warp::Reply, Error = warp::Rejection> + Clone {
    let logs_file = enclave_logs.clone();
    let history_script_logs = script_logs.clone();
    let log_counter1 = log_counter.clone();
    let log_counter2 = log_counter.clone();
    let home_html = include_str!("../assets/logs.html");

    let home_route = warp::path("logs")
        .and(warp::get())
        .map(move || warp::reply::html(home_html));

    let tail_log_route = warp::path("logs")
        .and(warp::path("tail-log-id"))
        .and(warp::get())
        .and_then(move || {
            let log_counter = log_counter1.clone();
            async move {
                let latest_log_id = log_counter.load(Ordering::Relaxed);
                Ok::<_, Infallible>(warp::reply::json(&json!({"log_id": latest_log_id})))
            }
        });

    let history_route = warp::path("logs")
        .and(warp::path("history"))
        .and(warp::query::<HashMap<String, String>>())
        .and_then(move |params: HashMap<String, String>| {
            let logs_file = logs_file.clone();
            let script_logs = history_script_logs.clone();
            let log_counter = log_counter2.clone();
            async move {
                let latest_log_id = log_counter.load(Ordering::Relaxed);
                let log_id = params
                    .get("log_id")
                    .and_then(|id| id.parse::<u64>().ok())
                    .unwrap_or(latest_log_id);

                let offset = params
                    .get("offset")
                    .and_then(|off| off.parse::<usize>().ok())
                    .unwrap_or(10);

                let result = fetch_logs_with_offset(&logs_file, log_id, offset).await;

                let response = match result {
                    Ok(logs) => warp::reply::json(&logs),
                    Err(err) => {
                        let _ = log_message(
                            &script_logs,
                            &err.context("failed to fetch logs with offset").to_string(),
                        )
                        .await;
                        warp::reply::json(&json!({"error": "Failed to retrieve logs."}))
                    }
                };

                Ok::<_, Infallible>(response)
            }
        });

    let sse_route = warp::path("logs")
        .and(warp::path("stream"))
        .and(warp::query::<HashMap<String, String>>())
        .and(warp::get())
        .map(move |params: HashMap<String, String>| {
            let logs_file = enclave_logs.to_string();
            let script_logs = script_logs.to_string();
            let log_counter = log_counter.clone();

            let start_from = params
                .get("start_from")
                .and_then(|id| id.parse::<u64>().ok())
                .unwrap_or_else(|| log_counter.load(Ordering::Relaxed));

            let (tx, mut rx) = tokio::sync::mpsc::channel(64);
            tokio::spawn(async move {
                follow_logs(&logs_file, &script_logs, start_from, tx).await;
            });
            // dropping the stream when the client goes away drops rx, which stops follow_logs
            let stream = async_stream::stream! {
                while let Some(line) = rx.recv().await {
                    yield Ok::<_, warp::Error>(warp::sse::Event::default().data(line));
                }
            };
            warp::sse::reply(warp::sse::keep_alive().stream(stream))
        });

    let cors = warp::cors()
        .allow_any_origin()
        .allow_headers(vec!["*"])
        .allow_methods(vec![Method::GET]);

    history_route
        .or(tail_log_route)
        .or(sse_route)
        .or(home_route)
        .with(cors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_path(name: &str) -> String {
        let path =
            std::env::temp_dir().join(format!("logger-http-test-{}-{name}", std::process::id()));
        let path = path.to_str().unwrap().to_owned();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
        path
    }

    fn lines(ids: std::ops::RangeInclusive<u64>) -> String {
        ids.map(|i| format!("[{i}] line {i}\n")).collect()
    }

    #[tokio::test]
    async fn history_returns_the_logs_before_an_id() {
        let path = test_path("history");
        std::fs::write(&path, lines(1..=50)).unwrap();

        let logs = fetch_logs_with_offset(&path, 21, 10).await.unwrap();

        assert_eq!(logs.len(), 10);
        assert_eq!(logs[0], "[11] line 11");
        assert_eq!(logs[9], "[20] line 20");

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn history_offset_is_capped() {
        let path = test_path("cap");
        std::fs::write(&path, lines(1..=1500)).unwrap();

        // used to be passed to Vec::with_capacity as is
        let logs = fetch_logs_with_offset(&path, 1501, usize::MAX)
            .await
            .unwrap();

        assert_eq!(logs.len(), MAX_HISTORY_OFFSET);
        assert_eq!(logs[0], "[501] line 501");
        assert_eq!(logs[999], "[1500] line 1500");

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn history_reads_across_a_rotation() {
        let path = test_path("rotated");
        std::fs::write(rotated_path(&path), lines(1..=30)).unwrap();
        std::fs::write(&path, lines(31..=40)).unwrap();

        let logs = fetch_logs_with_offset(&path, 41, 20).await.unwrap();

        assert_eq!(logs.len(), 20);
        assert_eq!(logs[0], "[21] line 21");
        assert_eq!(logs[19], "[40] line 40");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
    }

    #[tokio::test]
    async fn history_does_not_read_the_rotated_file_when_not_needed() {
        let path = test_path("rotated-unneeded");
        // anything read from the rotated file would show up first
        std::fs::write(rotated_path(&path), "[75] stale\n").unwrap();
        std::fs::write(&path, lines(51..=100)).unwrap();

        let logs = fetch_logs_with_offset(&path, 81, 10).await.unwrap();

        assert_eq!(logs.len(), 10);
        assert_eq!(logs[0], "[71] line 71");
        assert_eq!(logs[4], "[75] line 75");
        assert_eq!(logs[9], "[80] line 80");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
    }

    #[tokio::test]
    async fn history_reads_a_file_seen_twice_once() {
        // a rotation between the two opens shows the same file as current and rotated
        let path = test_path("rotated-twice");
        std::fs::write(&path, lines(11..=20)).unwrap();
        std::fs::hard_link(&path, rotated_path(&path)).unwrap();

        let logs = fetch_logs_with_offset(&path, 21, 20).await.unwrap();

        assert_eq!(logs.len(), 10);
        assert_eq!(logs[0], "[11] line 11");
        assert_eq!(logs[9], "[20] line 20");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
    }

    async fn next(rx: &mut tokio::sync::mpsc::Receiver<String>) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("no log in time")
            .expect("stream ended")
    }

    #[tokio::test]
    async fn stream_replays_logs_from_the_rotated_file() {
        let path = test_path("stream-replay");
        let script = test_path("stream-replay-script");
        std::fs::write(rotated_path(&path), lines(1..=5)).unwrap();
        std::fs::write(&path, lines(6..=8)).unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let (p, s) = (path.clone(), script.clone());
        tokio::spawn(async move { follow_logs(&p, &s, 3, tx).await });

        for i in 3..=8 {
            assert_eq!(next(&mut rx).await, format!("[{i}] line {i}"));
        }

        drop(rx);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
        let _ = std::fs::remove_file(&script);
    }

    #[tokio::test]
    async fn stream_reads_the_old_file_to_its_end_after_a_rotation() {
        let path = test_path("stream-drain");
        let script = test_path("stream-drain-script");
        std::fs::write(&path, lines(1..=3)).unwrap();

        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let (p, s) = (path.clone(), script.clone());
        tokio::spawn(async move { follow_logs(&p, &s, 1, tx).await });

        for i in 1..=3 {
            assert_eq!(next(&mut rx).await, format!("[{i}] line {i}"));
        }
        // let the reader reach the end of the file and wait
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        // one more line in the old file, then a rotation, all before the reader looks again
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(b"[4] line 4\n").unwrap();
        }
        std::fs::rename(&path, rotated_path(&path)).unwrap();
        std::fs::write(&path, lines(5..=5)).unwrap();

        assert_eq!(next(&mut rx).await, "[4] line 4");
        assert_eq!(next(&mut rx).await, "[5] line 5");

        drop(rx);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
        let _ = std::fs::remove_file(&script);
    }

    #[tokio::test]
    async fn history_skips_lines_that_are_not_logs() {
        let path = test_path("junk");
        std::fs::write(
            &path,
            "[1] one\n[2026-11-16 10:00:00] failed to fetch logs with offset\nnot a log\n[2] two\n",
        )
        .unwrap();

        let logs = fetch_logs_with_offset(&path, 3, 10).await.unwrap();

        assert_eq!(logs, vec!["[1] one", "[2] two"]);

        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn rotation_is_detected_by_inode() {
        let path = test_path("inode");
        std::fs::write(&path, lines(1..=3)).unwrap();
        let inode = std::fs::metadata(&path).map(|m| m.ino()).ok();

        assert!(!has_rotated(&path, inode).await);

        std::fs::rename(&path, rotated_path(&path)).unwrap();
        // new file is not there yet
        assert!(!has_rotated(&path, inode).await);

        std::fs::write(&path, lines(4..=5)).unwrap();
        assert!(has_rotated(&path, inode).await);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(rotated_path(&path));
    }

    #[test]
    fn log_lines_are_parsed() {
        assert_eq!(
            parse_log_line("[12] hello ] there"),
            Some((12, "hello ] there"))
        );
        assert_eq!(parse_log_line("[2026-11-16 10:00:00] hello"), None);
        assert_eq!(parse_log_line("hello"), None);
        assert_eq!(parse_log_line(""), None);
    }
}
