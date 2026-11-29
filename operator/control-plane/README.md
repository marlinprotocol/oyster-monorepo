![Marlin Oyster Logo](./logo.svg)

# Control Plane

The control plane listens to Market contract events and automatically manages infrastructure for Oyster enclaves. A server and a properly set up AWS account is required to run the control plane, see the [operator documentation](https://docs.marlin.org/oyster/join/cvm/) for more information on the prerequisites and where it fits in the broader picture.

The control plane manages EC2 instances and Elastic IPs. All resources are tagged with the following fields to make them easy to identify and manage without conflicts:
- `managedBy`, set to `marlin`
- `project`, set to `oyster`
- `jobId`, set to the job id that the instance is serving
- `operator`, set to the `provider` cli parameter
- `chainID`, set to the chain ID of the `rpc` cli parameter
- `contractAddress`, set to the `contract` cli parameter

Be careful using one or more of the same tags for any other instances running in the account, it might interfere with proper operation of the control plane.
 
## Build

```bash
cargo build --release
```

### Reproducible builds

Reproducible builds can be done using Nix. The monorepo provides a Nix flake which includes this project and can be used to trigger builds:

```bash
nix build -v .#<flavor>.operator.control-plane.<output>
```

Supported flavors:
- `gnu`
- `musl`

Supported outputs:
- `default`, same as `compressed`
- `uncompressed`
- `compressed`, using `upx`

### Prebuilt binaries

Prebuilt binaries can be obtained from the following URLs:

amd64: https://artifacts.marlin.org/oyster/binaries/control-plane_v3.0.0_linux_amd64 \
sha256: ff5c58ab5b09e3cd05ffc3d5d6ce65da07aa7529c6868d48a1adb3d301a63e2c

arm64: https://artifacts.marlin.org/oyster/binaries/control-plane_v3.0.0_linux_arm64 \
sha256: 76ce84122aef6963e595621daa84dff0d354fcfe42fc381cfc70cbd1f4e6d752

Built using Nix on the `control-plane-v3.0.0` tag.

## Usage

```
$ ./target/release/control-plane --help
Control plane for Oyster

Usage: control-plane [OPTIONS] --profile <PROFILE> --key-name <KEY_NAME> --db-url <DB_URL> --rates <RATES> --bandwidth <BANDWIDTH> --contract <CONTRACT> --provider <PROVIDER>

Options:
      --profile <PROFILE>
          AWS profile
      --key-name <KEY_NAME>
          AWS keypair name
      --regions <REGIONS>
          AWS regions [default: us-east-1,us-east-2,us-west-1,us-west-2,ca-central-1,sa-east-1,eu-north-1,eu-west-3,eu-west-2,eu-west-1,eu-central-1,eu-central-2,eu-south-1,eu-south-2,me-south-1,me-central-1,af-south-1,ap-south-1,ap-south-2,ap-northeast-1,ap-northeast-2,ap-northeast-3,ap-southeast-1,ap-southeast-2,ap-southeast-3,ap-southeast-4,ap-east-1]
      --db-url <DB_URL>
          Market DB url
      --rates <RATES>
          Rates location
      --bandwidth <BANDWIDTH>
          Bandwidth Rates location
      --contract <CONTRACT>
          Contract address
      --provider <PROVIDER>
          Provider address
      --blacklist <BLACKLIST>
          Blacklist location [default: ]
      --whitelist <WHITELIST>
          Whitelist location [default: ]
      --address-blacklist <ADDRESS_BLACKLIST>
          Address Blacklist location [default: ]
      --address-whitelist <ADDRESS_WHITELIST>
          Address Whitelist location [default: ]
      --port <PORT>
          Metadata server port [default: 8080]
      --terms-file <TERMS_FILE>
          Operator terms file, no terms are advertised or enforced without it
      --terms-required-from <TERMS_REQUIRED_FROM>
          Unix time from which opened jobs must carry accepted terms, missing terms are only logged without it
      --rpc-url <RPC_URL>
          RPC url used to check EIP-1271 signatures of contract wallets
      --terms-chain-id <TERMS_CHAIN_ID>
          Chain id of the EIP-712 domain of terms signatures [default: 42161]
      --terms-db-url <TERMS_DB_URL>
          DB url for the terms acceptances table, defaults to --db-url
  -h, --help
          Print help
  -V, --version
          Print version
```

## Operator terms

An operator can publish its own terms and require job owners to accept them. Without `--terms-file` the control plane advertises no terms and launches jobs as before.

### Terms file

```json
{ "versions": [
  { "version": "1", "url": "https://example.com/terms-v1.txt", "sha256": "0x…", "effectiveAt": 1796000000, "signature": "0x…" },
  { "version": "2", "url": "https://example.com/terms-v2.txt", "sha256": "0x…", "effectiveAt": 1798600000, "signature": "0x…" }
] }
```

- `sha256` is the sha256 of the exact bytes served at `url`, `0x` followed by 64 hex digits.
- `effectiveAt` is unix seconds and must be strictly increasing.
- `signature` is an EIP-712 `OperatorTermsEntry` signature by the provider key. `oyster-cvm terms sign` fetches the document, hashes it and prints the entry to paste into the file. Clients refuse terms whose signature does not match the provider.

The current version is the latest one with `effectiveAt` in the past, the next version is the earliest one in the future. The file is re-read when it changes and on `SIGHUP`. A file which fails to parse is logged and the previous versions are kept.

### Enforcement

With `--terms-required-from <unix>`, jobs opened at or after that time are launched only if their metadata has `"terms": "0x<sha256>"` of the version current at open time (or the next version) and the owner has accepted that version. Other jobs stay open but are not launched. Jobs opened before that time are not affected. Without `--terms-required-from`, jobs without the right terms are launched and logged.

When a new version takes effect, instances of jobs whose owners have not accepted it are stopped. The jobs are not closed and are still billed on chain until the owner closes them. Once the owner accepts the new version, the job is launched again on a fresh instance. A restarted control plane judges each job by its open time and the stored acceptances.

Acceptances from contract wallets are checked with EIP-1271, which needs `--rpc-url`.

### Routes

- `GET /spec` has `terms: { current, next }` when a terms file is set. `current` and `next` are entries from the terms file, or `null`.
- `POST /terms/acceptance` with `{ "message": { …OperatorTermsAcceptance… }, "signature": "0x…" }`, at most 8 KB. Returns `201 { "accepted": true, "version": "2" }`, `400 { "error": "<code>" }` with one of `bad_request`, `bad_statement`, `wrong_operator`, `unknown_terms`, `stale`, `nonce_used`, `bad_signature`, `terms_not_configured`, or `503 { "error": "rpc_unavailable" }`.
- `GET /terms/acceptance/{address}` returns `{ "accepted": [ { "version", "sha256", "acceptedAt" } ] }`.
- `GET /terms/job/{jobId}` returns `{ "state": "ok" | "stopped_terms" | "refused_terms", "requiredVersion", "requiredSha256", "stoppedAt" }`, or 404 for jobs the control plane is not managing.

The acceptance message is signed with the EIP-712 domain `{ name: "Oyster Operator Terms", version: "1", chainId }`, where `chainId` is `--terms-chain-id`:

```
OperatorTermsAcceptance(string statement, address signer, address operator, string termsUrl, bytes32 termsSha256, string termsVersion, uint64 effectiveAt, uint64 issuedAt, bytes32 nonce)
```

`statement` must be `I have read and accept this operator's terms for my jobs with it.`, `operator` must be `--provider`, the terms must be the current or next version, `issuedAt` must be within 600 seconds of the server clock and `nonce` must not have been used before.

### Storage

Acceptances are stored in the table `operator_terms_acceptances`, created at start-up in the database of `--terms-db-url`, or `--db-url` if not set. The database user needs permission to create tables there. The table is the operator's record of who accepted which terms: back it up, and keep it in a separate database with `--terms-db-url` if the indexer database is ever dropped and rebuilt.

## License

This project is licensed under the GNU AGPLv3 or any later version. See [LICENSE.txt](./LICENSE.txt).
