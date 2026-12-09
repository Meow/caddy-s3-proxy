# Changelog

## 1.1.0

* Built against Caddy 2.11.9, which is now the minimum.
* Dependencies updated. A few of Caddy's indirect dependencies are held below their latest release because newer ones break the build or need a newer Go: `quic-go` at v0.64.1 (v0.65.0 removes an API Caddy 2.11.9 uses), `go.step.sm/crypto` at v0.91.1 (v0.92 breaks `smallstep/certificates` v0.30.2), and `go-urlpattern` and `nebula` at their last releases that build with Go 1.26.
* Go 1.26 remains the minimum.
* Tags now carry the `v` prefix that Go modules require. Install with `@v1.1.0`.

## 1.0.0

First release.

* `s3_proxy`, an HTTP handler that fetches an object from an S3-compatible bucket with exactly one signed `GET` or `HEAD` per request and streams the body.
* Hand-rolled SigV4 signing, `Range` passed through and signed, no AWS SDK.
* The module reads nothing from the environment. Endpoint, bucket, region and credentials come from the configuration only, typically as `{$VAR}` placeholders substituted by the Caddyfile adapter.
* Response headers forwarded from an allowlist; `x-amz-*`, `cf-*`, `Server` and `Date` dropped. A header already set in front of the handler wins over the bucket's, as with `file_server`.
* A body that is cut short upstream aborts the connection, as `reverse_proxy` does, so that nothing in front stores a truncated response.
