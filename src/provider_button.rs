//! What Google's and Apple's buttons share: one look, and the web flow's way
//! of saying that it could not start.

use dioxus::prelude::*;
use g3_ui::{Button, ButtonExpand, ButtonFill, Color, Text, TextVariant};

/// A provider's button: its logo beside the label, the two centred together.
/// Under it, why the last try did not start.
///
/// `Button { start }` would pin the logo to the button's leading edge, far
/// from the words on a wide one. The logo's box and the label's least width
/// are the same for every provider, so logos line up in a column of buttons.
#[component]
pub(crate) fn ProviderButton(
    logo: Element,
    label: String,
    disabled: bool,
    error: Option<String>,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    rsx! {
        Button {
            fill: ButtonFill::Outline,
            color: Color::Neutral,
            expand: ButtonExpand::Block,
            disabled,
            onclick: move |event| onclick.call(event),
            span { style: "display: inline-flex; align-items: center; gap: 0.625rem",
                span { style: "display: inline-flex; flex: none; width: 1.25rem; justify-content: center",
                    {logo}
                }
                span { style: "min-width: 9.25em; text-align: start", "{label}" }
            }
        }
        if let Some(message) = error {
            div { role: "alert",
                Text { variant: TextVariant::Caption, color: Color::Danger, "{message}" }
            }
        }
    }
}

/// Runs a provider's web flow, which ends with the browser leaving for the
/// provider. `script` returns whether it got that far, and logs why when it did
/// not, which only the operator can use: the visitor is told `failed`.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub(crate) async fn start_web_flow(script: &str, failed: &str) -> Result<(), String> {
    match document::eval(script).join::<bool>().await {
        Ok(true) => Ok(()),
        _ => Err(failed.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logo_sits_beside_the_label_not_at_the_buttons_edge() {
        fn app() -> Element {
            rsx! {
                ProviderButton {
                    logo: rsx! { svg {} },
                    label: "Sign in with Example",
                    disabled: false,
                    error: "Not now.".to_string(),
                    onclick: |_| {},
                }
            }
        }
        let mut dom = VirtualDom::new(app);
        dom.rebuild_in_place();
        let html = dioxus::ssr::render(&dom);
        assert!(!html.contains("g3-btn-start"), "{html}");
        let logo = html.find("<svg").expect("a logo");
        let label = html.find("Sign in with Example").expect("a label");
        assert!(logo < label);
        assert!(html.contains("role=\"alert\"") && html.contains("Not now."));
    }
}
