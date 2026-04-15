# TodayRedir

Purpose:
- act as the local transparent proxy for redirected TCP flows
- recover original destination metadata
- choose direct or VPN upstream before any future WFP integration
- later recover original destination from WFP redirect records instead of synthetic metadata
- later integrate with `sing-box`

Current state:
- standalone TCP relay is implemented
- synthetic metadata protocol is available for testing without a driver
- accepted WFP-redirected sockets are now detected before synthetic header parsing
- WFP redirect context is parsed into original destination + upstream mode
- direct upstream and SOCKS5 CONNECT upstream are implemented
- UDP listener now shares the same loopback endpoint and queries `TodayWfp` for original destination metadata
- UDP direct relay and SOCKS5 UDP ASSOCIATE relay are implemented
- demo HTTP server and smoke client are available for local verification

Near-term milestones:
1. validate end-to-end UDP live traffic with manual host smoke
2. decide whether extra redirect-record propagation is required for specific Windows UDP client modes
3. add per-flow counters and structured logging
4. integrate upstream selection with local `sing-box`

Commands:
- `serve --listen 127.0.0.1:19090`
- `serve --config-path C:\ProgramData\TodayClient\today-redir.json`
- `serve --listen 127.0.0.1:19090 --default-socks5 127.0.0.1:7890`
- `demo-http --listen 127.0.0.1:19091 --body today-redir-ok`
- `http-get --proxy 127.0.0.1:19090 --target 127.0.0.1:19091`
- `print-example-header --target example.com:443 --upstream socks5 --socks5 127.0.0.1:7890`

Config file shape:
```json
{
  "listen": "127.0.0.1:19090",
  "default_socks5": null,
  "connect_timeout_ms": 5000,
  "header_timeout_ms": 3000
}
```

Synthetic metadata protocol:
1. Client opens a TCP connection to `today-redir`.
2. Client sends one JSON line like:
   `{"destination":"example.com:443","upstream":"socks5","socks5_server":"127.0.0.1:7890"}`
3. Server returns one JSON line:
   `{"status":"ok","connected_via":"socks5","destination":"example.com:443"}`
4. Both sides switch to raw bidirectional TCP relay.

Smoke-test:
- `powershell -ExecutionPolicy Bypass -File scripts/packaging/Invoke-RedirSmoke.ps1`
- or `npm run redir:smoke`
