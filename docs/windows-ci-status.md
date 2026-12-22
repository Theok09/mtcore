# Windows CI status

The Windows runner failed to build the `sha2-asm` backend with the MSVC toolchain. The dependency is now configured without the optional `asm` feature on Windows; other targets keep their existing feature. This changes backend selection, not the intended wire format.

CPU-dependent worker planning tests now use the runner's reported available parallelism rather than assuming four CPUs. Two loopback deadline tests allow more time for initial connection setup while retaining their separate request deadlines.

These edits were made without running tests, as explicitly requested. GitHub CI is skipped for this commit. No successful Windows run is claimed. Earlier Windows runs also reported unconfirmed requests in disconnect recovery tests; those results are not resolved by the backend selection and still require investigation and an actual Windows test run. The project is experimental, and this document is not a security audit or production-readiness claim.
