//! The words of each account email, in plain text and HTML.
//!
//! Deliberately plain: one sentence, one button, the link spelled out for
//! clients that strip buttons, and no images or tracking, which spam filters
//! and privacy-minded readers both treat better.

use super::OutgoingEmail;

/// Asks a new account to confirm its address. `link` signs it in.
pub fn verify_email(app_name: &str, link: &str) -> OutgoingEmail {
    compose(
        format!("Confirm your email for {app_name}"),
        app_name,
        &format!("Confirm this address to finish creating your {app_name} account."),
        "Confirm email",
        link,
        "This link works once and expires in 24 hours. If you did not create an account, ignore this email.",
    )
}

/// Lets an account choose a new password.
pub fn password_reset(app_name: &str, link: &str) -> OutgoingEmail {
    compose(
        format!("Reset your {app_name} password"),
        app_name,
        &format!("Someone asked to reset the password for your {app_name} account."),
        "Choose a new password",
        link,
        "This link works once and expires in 30 minutes. If you did not ask, ignore this email: your password has not changed.",
    )
}

/// Tells the owner their password changed, in case it was not them.
pub fn password_changed(app_name: &str) -> OutgoingEmail {
    let subject = format!("Your {app_name} password was changed");
    let lead = format!(
        "The password for your {app_name} account was just changed, and every other device was signed out."
    );
    let warning = "If this was not you, reset your password from the sign-in screen now and reply to this email.";
    OutgoingEmail {
        text: format!("{lead}\n\n{warning}\n\n- {app_name}\n"),
        html: page(
            app_name,
            &format!(
                "<p style=\"margin:0 0 16px\">{lead}</p><p style=\"margin:0;color:#555\">{warning}</p>",
                lead = escape(&lead),
                warning = escape(warning),
            ),
        ),
        subject,
    }
}

fn compose(
    subject: String,
    app_name: &str,
    lead: &str,
    action: &str,
    link: &str,
    footnote: &str,
) -> OutgoingEmail {
    let text = format!("{lead}\n\n{action}:\n{link}\n\n{footnote}\n\n- {app_name}\n");
    let link = escape(link);
    let html = page(
        app_name,
        &format!(
            "<p style=\"margin:0 0 24px\">{lead}</p>\
             <p style=\"margin:0 0 24px\"><a href=\"{link}\" style=\"display:inline-block;padding:12px 20px;border-radius:8px;background:#111;color:#fff;text-decoration:none;font-weight:600\">{action}</a></p>\
             <p style=\"margin:0 0 16px;font-size:13px;color:#555\">Or open this link:<br><a href=\"{link}\" style=\"color:#555;word-break:break-all\">{link}</a></p>\
             <p style=\"margin:0;font-size:13px;color:#555\">{footnote}</p>",
            lead = escape(lead),
            action = escape(action),
            footnote = escape(footnote),
        ),
    );
    OutgoingEmail {
        subject,
        text,
        html,
    }
}

fn page(app_name: &str, body: &str) -> String {
    format!(
        "<!doctype html><html><body style=\"margin:0;padding:24px;background:#f5f5f5\">\
         <div style=\"max-width:480px;margin:0 auto;padding:32px;background:#fff;border-radius:12px;\
         font:16px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#111\">\
         <p style=\"margin:0 0 24px;font-weight:700\">{app_name}</p>{body}</div></body></html>",
        app_name = escape(app_name),
    )
}

/// Escapes text for HTML content and double-quoted attributes.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            other => escaped.push(other),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "https://app.example.com/verify-email?token=abc&x=1";

    #[test]
    fn a_verification_carries_the_link_in_both_bodies() {
        let email = verify_email("Media Mancer", LINK);
        assert_eq!(email.subject, "Confirm your email for Media Mancer");
        assert!(email.text.contains(LINK));
        assert!(
            email
                .html
                .contains("https://app.example.com/verify-email?token=abc&amp;x=1")
        );
        assert!(email.text.contains("24 hours"));
    }

    #[test]
    fn a_reset_says_how_long_it_lasts() {
        let email = password_reset("Greenside Partee", LINK);
        assert_eq!(email.subject, "Reset your Greenside Partee password");
        assert!(email.text.contains("30 minutes"));
        assert!(email.text.contains(LINK));
    }

    #[test]
    fn a_change_notice_has_no_link() {
        let email = password_changed("Donation Engine");
        assert!(!email.text.contains("http"));
        assert!(!email.html.contains("href"));
        assert!(email.text.contains("signed out"));
    }

    #[test]
    fn markup_in_a_name_is_escaped() {
        let email = password_changed("<b>\"A&B\"</b>");
        assert!(
            email
                .html
                .contains("&lt;b&gt;&quot;A&amp;B&quot;&lt;/b&gt;")
        );
        assert!(!email.html.contains("<b>"));
    }
}
