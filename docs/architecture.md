# HTTPS on one host

```mermaid
flowchart TD
    Internet --> NIC[Network card] --> TCP[TCP sockets]
    Systemd[systemd] -.->|Opens ports at startup| TCP

    subgraph App["App process · app user"]
        TLS["managed-tls<br/>TLS handshake"] --> HTTP[HTTP/1.1 and HTTP/2]
        HTTP -->|Canonical host| Handler[App handler]
        HTTP -->|www| Redirect[308 redirect to HTTPS]
    end

    TCP -->|443| TLS
    TCP -->|80| Redirect
    Handler <--> DB[(App storage)]

    subgraph Manager["Certificate manager · separate user"]
        ACME[Issue and renew certificates] --> Signer[Sign TLS handshakes]
    end

    TLS <-->|Unix socket| Signer
    ACME <-->|ACME| LE["Let's Encrypt"]
    LE -.->|TLS-ALPN-01 on port 443| NIC
    Signer <--> Keys[(Private keys and certificates)]
    ACME <--> Keys
```

The app holds session keys and reads plaintext. It can request signatures
but cannot read the manager's private keys. If the manager stops, existing
connections continue and new handshakes fail.
