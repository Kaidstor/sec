use serde::Serialize;
use std::sync::Mutex;
use tauri::State;

#[derive(Serialize)]
pub struct AddRequest {
    path: Option<String>,
}

pub type PendingAdd = Mutex<Option<AddRequest>>;

#[tauri::command]
pub fn take_add_request(pending: State<'_, PendingAdd>) -> Option<AddRequest> {
    pending.lock().unwrap().take()
}

#[cfg(target_os = "macos")]
pub fn open(app: &tauri::AppHandle, urls: &[tauri::Url]) {
    use tauri::{Emitter, Manager};

    if let Some(request) = urls.iter().rev().find_map(parse_add_url) {
        // On cold launch WKWebView may not be listening yet.
        *app.state::<PendingAdd>().lock().unwrap() = Some(request);
        super::reveal_window(app);
        let _ = app.emit_to("main", "sec:add-request", ());
    }
}

#[cfg(any(target_os = "macos", test))]
fn parse_add_url(url: &tauri::Url) -> Option<AddRequest> {
    if url.scheme() != "sec"
        || url.host_str() != Some("add")
        || !matches!(url.path(), "" | "/")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some()
        || url.fragment().is_some()
    {
        return None;
    }

    let mut params = url.query_pairs();
    let path = match params.next() {
        None => None,
        Some((name, path)) if name == "path" && params.next().is_none() => Some(path.into_owned()),
        _ => return None,
    };
    Some(AddRequest { path })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_links_accept_only_an_optional_path() {
        let parse = |url| parse_add_url(&tauri::Url::parse(url).unwrap());
        assert!(parse("sec://add").unwrap().path.is_none());
        assert_eq!(
            parse("sec://add?path=tmp%40prod%2FTOKEN")
                .unwrap()
                .path
                .as_deref(),
            Some("tmp@prod/TOKEN")
        );
        for url in [
            "sec://capture?path=tmp/val",
            "sec://add/save",
            "sec://add?path=tmp/val&value=test",
            "sec://add?path=tmp/val&path=tmp/other",
        ] {
            assert!(parse(url).is_none());
        }
    }
}
