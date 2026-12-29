# xmip-core-authenticate-api-key

Authenticate by API key, both sides. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

No standard stands behind an API key, and none says where it travels: the header or the query parameter is the protocol's.

- **Inward**, `ApiKeyAuthenticator` verifies the key the first gate read (`identify/api-key`), which rides as the `api-key` proof and never reaches the record. It finds the keys the claim names, by the id each was issued under or by `sha256:` and the first eight bytes of its SHA-256 (`is_named`), hashes the key presented, compares it with each in constant time, then reads the expiry. The keys are the capability's hashed secret store, `authenticate::secret`, which `bearer` shares. An expired key is refused with the moment it expired; a key the name does not hold is refused without saying what the store holds.
- **Outward**, `ApiKeyPresenter` presents an `api-key` identity's key as it is held, in the field the protocol names (`Frame::Key`; ADR-0019 clause 3). An empty key, or one holding a control character that would end its field, is refused without saying the key.

`xmip-service` links the presenter, behind `authenticate-api-key`, which the Azure Event Grid transport brings, since it carries a key (ADR-0019, amendment 2026-12-05), and the authenticator with it: a Receive Location accepting `api-key` holds a key to the secret a Party's `receive` identity names.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
