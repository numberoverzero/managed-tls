use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ::http::header::{HOST, LOCATION};
use ::http::{HeaderValue, Request, Response, StatusCode};
use http_body_util::{Either, Empty};
use hyper::body::{Body, Bytes, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tower::{BoxError, Service, ServiceExt};

use crate::Config;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Plain,
    Http1,
    Http2,
}

impl Protocol {
    pub(crate) fn tls(alpn: Option<&[u8]>) -> Self {
        match alpn {
            Some(b"h2") => Self::Http2,
            _ => Self::Http1,
        }
    }
}

pub(crate) async fn serve<I, S, B>(
    io: I,
    protocol: Protocol,
    config: Arc<Config>,
    app: S,
    shutdown: impl Future<Output = ()>,
) -> Result<(), hyper::Error>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Service<Request<Incoming>, Response = Response<B>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Into<BoxError>,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: Into<BoxError>,
{
    let service = service_fn(move |request| {
        let route = match redirect(&request, protocol, &config) {
            Ok(None) => Ok(app.clone()),
            Ok(Some(location)) => Err((StatusCode::PERMANENT_REDIRECT, Some(location))),
            Err(status) => Err((status, None)),
        };
        async move {
            let (status, location) = match route {
                Ok(app) => return app.oneshot(request).await.map(|r| r.map(Either::Left)),
                Err(reply) => reply,
            };
            let mut response = Response::new(Either::Right(Empty::<B::Data>::new()));
            *response.status_mut() = status;
            if let Some(location) = location {
                response.headers_mut().insert(LOCATION, location);
            }
            Ok(response)
        }
    });
    let io = TokioIo::new(io);
    if protocol == Protocol::Http2 {
        let conn = http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_secs(30))
            .keep_alive_timeout(Duration::from_secs(15))
            .serve_connection(io, service);
        drive(conn, shutdown, http2::Connection::graceful_shutdown).await
    } else {
        let conn = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(15))
            .serve_connection(io, service);
        drive(conn, shutdown, http1::Connection::graceful_shutdown).await
    }
}

async fn drive<C: Future<Output = Result<(), hyper::Error>>>(
    conn: C,
    shutdown: impl Future<Output = ()>,
    graceful_shutdown: impl FnOnce(Pin<&mut C>),
) -> Result<(), hyper::Error> {
    tokio::pin!(conn);
    tokio::select! {
        result = &mut conn => result,
        () = shutdown => {
            graceful_shutdown(conn.as_mut());
            conn.await
        }
    }
}

fn redirect<T>(
    request: &Request<T>,
    protocol: Protocol,
    config: &Config,
) -> Result<Option<HeaderValue>, StatusCode> {
    let (scheme, port) = if protocol == Protocol::Plain {
        ("http", 80)
    } else {
        ("https", 443)
    };
    let uri = request.uri();
    if !uri.path().starts_with('/') || uri.scheme_str().is_some_and(|s| s != scheme) {
        return Err(StatusCode::BAD_REQUEST);
    }
    // HTTP/2 uses :authority. Absolute-form HTTP/1.1 requests carry both.
    let authority = uri.authority().map(|a| a.as_str());
    let mut hosts = request.headers().get_all(HOST).iter();
    let host = match hosts.next() {
        Some(value) => value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?,
        None if protocol == Protocol::Http2 => authority.ok_or(StatusCode::BAD_REQUEST)?,
        None => return Err(StatusCode::BAD_REQUEST),
    };
    if hosts.next().is_some() || authority.is_some_and(|a| !host.eq_ignore_ascii_case(a)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let host = if let Some((host, raw)) = host.split_once(':') {
        let number = raw.parse::<u16>().map_err(|_| StatusCode::BAD_REQUEST)?;
        if number == 0 || raw.starts_with('+') || (number != port && !config.is_local()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        host
    } else {
        host
    };
    let canonical = config
        .canonical(host)
        .ok_or(StatusCode::MISDIRECTED_REQUEST)?;
    if protocol != Protocol::Plain && host.eq_ignore_ascii_case(canonical) {
        return Ok(None);
    }
    let path = uri.path_and_query().ok_or(StatusCode::BAD_REQUEST)?;
    HeaderValue::from_maybe_shared(Bytes::from(format!("https://{canonical}{path}")))
        .map(Some)
        .map_err(|_| StatusCode::BAD_REQUEST)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::future::pending;

    use http_body_util::Full;
    use hyper::body::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::sync::Notify;

    use super::*;

    fn config() -> Config {
        Config {
            domains: vec!["recipes.example.org".into()],
            redirect_www: true,
            email: "admin@example.org".into(),
            state: "/tmp/test".into(),
        }
    }

    #[tokio::test]
    async fn redirects_in_one_hop_preserving_path_and_query() {
        for (protocol, host) in [
            (Protocol::Plain, "recipes.example.org:80"),
            (Protocol::Plain, "www.recipes.example.org"),
            (Protocol::tls(None), "WWW.recipes.example.org:443"),
        ] {
            let app = tower::service_fn(|_| async {
                Ok::<_, Infallible>(Response::new(Empty::<Bytes>::new()))
            });
            let (mut client, io) = duplex(4096);
            let server = tokio::spawn(serve(io, protocol, Arc::new(config()), app, pending()));
            let request = format!(
                "POST /a%2Fb?q=x+y&n=3 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.unwrap();
            let mut reply = String::new();
            client.read_to_string(&mut reply).await.unwrap();
            server.await.unwrap().unwrap();
            assert!(reply.starts_with("HTTP/1.1 308 "), "{reply}");
            assert!(
                reply.contains("https://recipes.example.org/a%2Fb?q=x+y&n=3\r\n"),
                "{reply}"
            );
        }
    }

    #[test]
    fn rejects_invalid_or_ambiguous_targets() {
        for (uri, hosts) in [
            ("/", vec![]),
            ("/", vec!["other.example.org"]),
            ("/", vec!["user@recipes.example.org"]),
            ("/", vec!["recipes.example.org:8080"]),
            ("/", vec!["recipes.example.org", "recipes.example.org"]),
            ("http://other.example.org/", vec!["recipes.example.org"]),
            ("http://recipes.example.org/", vec!["other.example.org"]),
            ("recipes.example.org:80", vec!["recipes.example.org:80"]),
        ] {
            let mut request = Request::builder().uri(uri);
            for host in hosts {
                request = request.header(HOST, host);
            }
            let request = request.body(()).unwrap();
            assert!(
                redirect(&request, Protocol::Plain, &config()).is_err(),
                "{request:?}"
            );
        }
    }

    #[test]
    fn accepts_http2_authority_and_rejects_a_conflicting_host() {
        let h2 = Protocol::tls(Some(b"h2"));
        let mut request = Request::get("https://recipes.example.org/a")
            .body(())
            .unwrap();
        assert_eq!(redirect(&request, h2, &config()), Ok(None));
        request
            .headers_mut()
            .insert(HOST, "www.recipes.example.org".parse().unwrap());
        assert_eq!(
            redirect(&request, h2, &config()),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn local_https_accepts_a_nondefault_port() {
        let request = Request::get("/")
            .header(HOST, "localhost:8443")
            .body(())
            .unwrap();
        assert_eq!(
            redirect(&request, Protocol::tls(None), &Config::localhost()),
            Ok(None)
        );
    }

    #[tokio::test]
    async fn shutdown_finishes_an_in_flight_application_response() {
        let started = Arc::new(Notify::new());
        let finish = Arc::new(Notify::new());
        let shutdown = {
            let started = started.clone();
            let finish = finish.clone();
            async move {
                started.notified().await;
                finish.notify_one();
            }
        };
        let app = tower::service_fn(move |req: Request<Incoming>| {
            started.notify_one();
            let finish = finish.clone();
            async move {
                finish.notified().await;
                Ok::<_, Infallible>(Response::new(Full::<Bytes>::from(req.uri().to_string())))
            }
        });
        let (mut client, io) = duplex(4096);
        let server = tokio::spawn(serve(
            io,
            Protocol::tls(Some(b"http/1.1")),
            Arc::new(config()),
            app,
            shutdown,
        ));
        client
            .write_all(b"GET /cook HTTP/1.1\r\nHost: recipes.example.org\r\n\r\n")
            .await
            .unwrap();
        let mut reply = String::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_string(&mut reply))
            .await
            .unwrap()
            .unwrap();
        server.await.unwrap().unwrap();
        assert!(reply.ends_with("\r\n\r\n/cook"), "{reply}");
    }
}
