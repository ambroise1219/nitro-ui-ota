# @ota/storage

Immutable, content-addressed artifact storage for OTA release bundles and external assets.

Run `bun run build` to generate the Node.js ESM package in `dist/`. Bun workspace consumers resolve the TypeScript source directly; Node consumers use the compiled output.

## Interface

`ArtifactStore` exposes three operations:

- `put({ body, sha256, size, contentType? })` streams an upload, validates its SHA-256 and exact byte length, then creates the object once.
- `head(sha256)` returns validated metadata or `null` when the object is absent.
- `get(sha256)` returns a stream that checks SHA-256 and byte length as it is consumed.

The only accepted object address is a lowercase SHA-256 digest. Implementations derive the key as `sha256/<first-two-hex>/<full-digest>`; callers cannot provide arbitrary object keys or path segments.

## Filesystem backend

`FileSystemArtifactStore` is intended for local development and tests. It requires an absolute, existing root directory with owner-only permissions (`0700`); it rejects a broadly accessible root without changing its permissions. It tightens child storage directories to `0700` and writes temporary files with restrictive permissions. It verifies the stream before publishing a read-only object (`0444`) with an atomic hard link. Hard-link creation fails if the content-addressed destination already exists, so an existing object is never replaced. Failed or partial uploads remove their temporary directory.

The implementation flushes the verified file before publication and flushes the parent directory after creating the hard link. Directory `fsync` is best-effort on filesystems that reject syncing directories; on those filesystems publication remains atomic, but power-loss durability of the directory entry cannot be guaranteed by this package.

The filesystem backend assumes the configured root is owned by the service account and is not writable by untrusted local users. It is not a distributed store and should not be used as the production artifact backend.

The filesystem backend persists content bytes and their digest/length; it does not persist the optional `contentType` metadata.

## S3-compatible backend

`S3ArtifactStore` uses AWS SDK v3 and accepts an injected `S3Client` for application configuration and tests. Uploads are first spooled to a private temporary file so the implementation can validate the complete body before sending it. Each `PutObject` includes:

- the derived content-addressed key;
- exact `ContentLength` and `ChecksumSHA256`;
- `IfNoneMatch: "*"` to require create-only writes;
- SHA-256 and size metadata for subsequent HEAD validation.

The implementation does not set a public ACL or generate public URLs. Configure the bucket with public access blocked and a private bucket policy. The selected S3-compatible provider must support conditional `PutObject` with `If-None-Match` and SHA-256 checksums; the implementation fails closed when HEAD metadata or checksums do not match. The upload currently uses a single `PutObject` request and therefore inherits its 5 GiB object-size limit.

Mocked AWS SDK command tests verify the request conditions and validation logic. They do not establish compatibility with a specific S3-compatible server such as RustFS; run a real provider compatibility test before production use.

## Safe retrieval and activation

Both backends verify retrieved bytes while the stream is consumed. A stream is trusted only after it reaches end-of-stream without an integrity error. Consumers must write to a staging file and wait for the complete pipeline to succeed before making the artifact active.

`writeVerifiedArtifactToFile(stream, destinationPath, expected)` provides that boundary: it validates the complete stream, writes to a temporary file beside the destination, flushes the file, and atomically publishes the verified file with a create-only hard link. The destination directory must already exist. The promise resolves only after verification and publication succeed. A failed download or mismatch removes the temporary file and leaves the destination untouched. Parent-directory `fsync` is best-effort where the filesystem supports it.

## Limitations

- Node.js 22 or newer is required.
- The filesystem implementation is local development/test storage only.
- S3 bucket privacy, credentials, endpoint configuration, lifecycle/retention and backup policy are owned by the deployer.
- S3-compatible conditional-write and checksum support must be verified against the chosen provider; RustFS compatibility has not yet been exercised.
- Presigned URL creation, including the Control Plane's `ArtifactStorage.createDownloadUrl()` port and upload initiation, belongs to the Control Plane S3 adapter and will be implemented in that integration with short-lived URLs. The filesystem backend does not fabricate download URLs.
- Deletion, retention policies, multipart uploads, CDN URLs and direct upload orchestration are intentionally outside this package.
