# Windows CI status

Windows uses the portable SHA-2 backend. The CI matrix reports Windows, Linux and macOS results independently.

The [0.1.2 Windows run](https://github.com/Theok09/mtcore/actions/runs/51035942536) reported `Unconfirmed` in two disconnect recovery scenarios. The updated fixtures let the server close the first connection after reading the requests. On reconnect, the concurrent fixture reports each request's observed delivery status and checks exactly three executions for three submitted requests. Refer to the [CI history](https://github.com/Theok09/mtcore/actions/workflows/ci.yml) for platform results.
