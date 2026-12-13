# managed-tls

```mermaid
flowchart TD
    Internet["Internet"]
    NIC["Network card"]
    Kernel["Linux kernel · TCP sockets"]
    Systemd["systemd"]

    Internet --> NIC --> Kernel
    Systemd -.->|Opens privileged ports at startup| Kernel

    subgraph App["Application process · app user"]
        direction TB
        TLS["managed-tls<br/>TLS termination"]
        HTTP["HTTP/1.1 and HTTP/2"]
        Redirect["HTTPS and www redirects"]
        Handler["Backend application"]
        TLS --> HTTP
        HTTP -->|Canonical hostname| Handler
        HTTP -->|www| Redirect
    end

    Kernel -->|443| TLS
    Kernel -->|80| Redirect

    subgraph Manager["Certificate process · separate user"]
        Signer["Private key signing"]
        ACME["Certificate issuance<br/>and renewal"]
    end

    TLS <-->|Local Unix socket<br/>Certificates and signatures| Signer
    ACME --> Signer
    ACME <-->|ACME| LE["Let's Encrypt"]

    LE -.->|TLS-ALPN-01 on port 443| NIC
    Handler <--> DB[("App storage")]
    Signer <--> Keys[("TLS state<br/>Private keys and certificates")]
    ACME <--> Keys
```
