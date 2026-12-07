//! The one-request listener a desktop app's sign-in waits on: the browser
//! comes back to `http://127.0.0.1:<port>/` with the result in the query
//! (RFC 8252's loopback redirect). Shared by Google's desktop flow, which
//! Google redirects here, and Apple's, which the server redirects here.

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// The largest request head the listener reads: a redirect is one line.
const MAX_REQUEST: usize = 16 * 1024;

/// The page the browser shows once it has handed the result over.
const DONE_PAGE: &str = "<!doctype html><meta charset=utf-8><title>Signed in</title>\
<body style=\"font:16px system-ui;margin:3em\"><p>You can close this tab and return to the app.";

/// The page shown when the redirect carries an error or does not match.
const FAILED_PAGE: &str = "<!doctype html><meta charset=utf-8><title>Not signed in</title>\
<body style=\"font:16px system-ui;margin:3em\"><p>Sign-in did not finish. Return to the app to try again.";

/// What one request to `/` says, as the caller reads its query.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer<T> {
    /// Not the redirect: answer 404 and keep waiting.
    Ignore,
    /// The result: show the done page and return it.
    Done(T),
    /// A failure to report: show the failed page and return it.
    Failed(String),
}

/// Binds a listener on `127.0.0.1` on a port the system picks; `127.0.0.1`
/// by number, since `localhost` can resolve elsewhere.
pub(crate) async fn bind() -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|error| format!("Could not wait for the browser ({error})."))?;
    let port = listener
        .local_addr()
        .map_err(|error| error.to_string())?
        .port();
    Ok((listener, port))
}

/// The query of a `GET /` request line; `None` for any other request (a
/// browser asking for `/favicon.ico`).
fn query_of(request_line: &str) -> Option<Vec<(String, String)>> {
    let mut parts = request_line.split(' ');
    let (Some("GET"), Some(target)) = (parts.next(), parts.next()) else {
        return None;
    };
    let url = url::Url::parse(&format!("http://127.0.0.1{target}")).ok()?;
    (url.path() == "/").then(|| url.query_pairs().into_owned().collect())
}

/// Waits on `listener` until `read` makes something of a request to `/`,
/// answers the browser with a page, and returns it.
pub(crate) async fn receive<T>(
    listener: TcpListener,
    read: impl Fn(&[(String, String)]) -> Answer<T>,
) -> Result<T, String> {
    loop {
        let (mut stream, _) = listener.accept().await.map_err(|error| error.to_string())?;
        let mut head = Vec::new();
        let mut buffer = [0; 2048];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") && head.len() < MAX_REQUEST {
            let Ok(read) = stream.read(&mut buffer).await else {
                break;
            };
            if read == 0 {
                break;
            }
            head.extend_from_slice(&buffer[..read]);
        }
        let head = String::from_utf8_lossy(&head);
        let answer = query_of(head.lines().next().unwrap_or_default())
            .map_or(Answer::Ignore, |query| read(&query));
        let (status, page) = match &answer {
            Answer::Ignore => ("404 Not Found", ""),
            Answer::Done(_) => ("200 OK", DONE_PAGE),
            Answer::Failed(_) => ("400 Bad Request", FAILED_PAGE),
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
             Connection: close\r\n\r\n{page}",
            page.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
        match answer {
            Answer::Ignore => continue,
            Answer::Done(value) => return Ok(value),
            Answer::Failed(message) => return Err(message),
        }
    }
}

/// The value of `name` in a query.
pub(crate) fn get<'a>(query: &'a [(String, String)], name: &str) -> Option<&'a str> {
    query
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_get_of_the_root_has_a_query() {
        assert_eq!(
            query_of("GET /?a=1&b=%2F HTTP/1.1"),
            Some(vec![("a".into(), "1".into()), ("b".into(), "/".into())])
        );
        assert_eq!(query_of("GET / HTTP/1.1"), Some(vec![]));
        assert_eq!(query_of("GET /favicon.ico HTTP/1.1"), None);
        assert_eq!(query_of("POST /?a=1 HTTP/1.1"), None);
        assert_eq!(query_of(""), None);
    }

    #[tokio::test]
    async fn the_listener_answers_the_browser_and_returns_the_result() {
        let (listener, port) = bind().await.unwrap();
        let browser = tokio::spawn(async move {
            let mut answers = Vec::new();
            for target in ["/favicon.ico", "/?code=the-code"] {
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let request = format!("GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                stream.write_all(request.as_bytes()).await.unwrap();
                let mut answer = String::new();
                stream.read_to_string(&mut answer).await.unwrap();
                answers.push(answer);
            }
            answers
        });
        let code = receive(listener, |query| match get(query, "code") {
            Some(code) => Answer::Done(code.to_owned()),
            None => Answer::Failed("no code".into()),
        })
        .await
        .unwrap();
        assert_eq!(code, "the-code");
        let answers = browser.await.unwrap();
        assert!(answers[0].starts_with("HTTP/1.1 404"));
        assert!(answers[1].starts_with("HTTP/1.1 200") && answers[1].contains("close this tab"));
    }
}
