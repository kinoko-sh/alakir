//! Minimal, CSP-locked first-party login & invite onboarding HTML + inline-free JS.

use alakir_core::auth::{AuthRealmSpec, SignupPolicy};

use super::gateway::{escape_html, url_encode};

/// Inline-free vanilla JS served at `/__alakir_auth/assets/auth.js` (`script-src 'self'`).
pub const AUTH_JS: &str = r#"
function b64uToBytes(s) {
  const pad = '='.repeat((4 - (s.length % 4)) % 4);
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64u(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}
function setStatus(msg, isErr) {
  const el = document.getElementById('status');
  if (!el) return;
  el.textContent = msg;
  el.style.color = isErr ? '#f87171' : '#94a3b8';
}
async function passkeyLogin(next) {
  try {
    setStatus('Waiting for passkey...', false);
    const r1 = await fetch('/__alakir_auth/passkey/login/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    if (!r1.ok) throw new Error((await r1.json()).error || 'Failed to start login');
    const opts = await r1.json();
    opts.challenge = b64uToBytes(opts.challenge);
    const cred = await navigator.credentials.get({ publicKey: opts });
    const r2 = await fetch('/__alakir_auth/passkey/login/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        credential_id: cred.id,
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        authenticator_data: bytesToB64u(cred.response.authenticatorData),
        signature: bytesToB64u(cred.response.signature)
      })
    });
    if (!r2.ok) throw new Error((await r2.json()).error || 'Passkey verification failed');
    window.location.assign(next || '/');
  } catch (e) {
    setStatus(e.message || String(e), true);
  }
}
async function passkeyRegister(payload, next) {
  try {
    setStatus('Creating passkey...', false);
    const r1 = await fetch('/__alakir_auth/passkey/register/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (!r1.ok) throw new Error((await r1.json()).error || 'Failed to start registration');
    const opts = await r1.json();
    opts.challenge = b64uToBytes(opts.challenge);
    opts.user.id = b64uToBytes(opts.user.id);
    const cred = await navigator.credentials.create({ publicKey: opts });
    const r2 = await fetch('/__alakir_auth/passkey/register/finish', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client_data_json: bytesToB64u(cred.response.clientDataJSON),
        attestation_object: bytesToB64u(cred.response.attestationObject)
      })
    });
    if (!r2.ok) throw new Error((await r2.json()).error || 'Registration failed');
    window.location.assign(next || '/');
  } catch (e) {
    setStatus(e.message || String(e), true);
  }
}
window.addEventListener('DOMContentLoaded', () => {
  const root = document.getElementById('auth-root');
  if (!root) return;
  const next = root.dataset.next || '/';
  const loginBtn = document.getElementById('btn-passkey-login');
  if (loginBtn) loginBtn.addEventListener('click', () => passkeyLogin(next));
  const inviteBtn = document.getElementById('btn-invite-passkey');
  if (inviteBtn) inviteBtn.addEventListener('click', () => passkeyRegister({ label: 'Passkey' }, next));
  const signupForm = document.getElementById('form-signup');
  if (signupForm) {
    signupForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const email = document.getElementById('signup-email').value.trim();
      passkeyRegister({ email, label: 'Passkey' }, next);
    });
  }
});
"#;

const BASE_CSS: &str = r#"
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b1020;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif}
.card{width:min(380px,92vw);padding:28px;border-radius:14px;background:#11182c;border:1px solid #1e293b;box-shadow:0 20px 50px rgba(0,0,0,.4)}
h1{margin:0 0 6px;font-size:20px;font-weight:600}
p.sub{margin:0 0 20px;color:#94a3b8;font-size:14px}
button,a.btn{display:block;width:100%;box-sizing:border-box;text-align:center;text-decoration:none;padding:11px 14px;margin-bottom:10px;border-radius:8px;border:1px solid #334155;background:#1e293b;color:#f8fafc;font-size:14px;font-weight:500;cursor:pointer}
button.primary{background:#2563eb;border-color:#2563eb}
button:hover,a.btn:hover{filter:brightness(1.1)}
input{width:100%;box-sizing:border-box;padding:10px 12px;margin-bottom:10px;border-radius:8px;border:1px solid #334155;background:#0b1020;color:#f8fafc;font-size:14px}
.sep{margin:16px 0;text-align:center;color:#64748b;font-size:12px}
#status{margin-top:12px;font-size:13px;min-height:18px;color:#94a3b8}
"#;

pub fn render_login_page(realm: &AuthRealmSpec, next: &str) -> String {
    let title = if realm.name.is_cluster() {
        "Alakir Cluster Sign In".to_string()
    } else {
        format!("Sign In — {}", realm.name.0)
    };
    let mut actions = String::new();
    if realm.passkeys {
        actions.push_str(r#"<button id="btn-passkey-login" class="primary" type="button">Sign in with Passkey</button>"#);
    }
    for p in &realm.oidc {
        let label = p.display_name.as_deref().unwrap_or(&p.id);
        let href = format!(
            "/__alakir_auth/oidc/{}/start?next={}",
            url_encode(&p.id),
            url_encode(next)
        );
        actions.push_str(&format!(
            r#"<a class="btn" href="{}">Continue with {}</a>"#,
            escape_html(&href),
            escape_html(label)
        ));
    }
    if realm.passkeys && matches!(realm.signup, SignupPolicy::Open) {
        actions.push_str(
            r#"<div class="sep">or create an account</div>
            <form id="form-signup">
              <input id="signup-email" type="email" required placeholder="you@example.com" autocomplete="username webauthn" />
              <button type="submit">Register with Passkey</button>
            </form>"#,
        );
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{}</title><style>{BASE_CSS}</style><script src=\"/__alakir_auth/assets/auth.js\" defer></script></head>\
         <body><main id=\"auth-root\" class=\"card\" data-next=\"{}\"><h1>{}</h1><p class=\"sub\">Realm: {}</p>{}<div id=\"status\"></div></main></body></html>",
        escape_html(&title),
        escape_html(next),
        escape_html(&title),
        escape_html(&realm.name.0),
        actions,
    )
}

pub fn render_invite_page(realm: &AuthRealmSpec, email: &str) -> String {
    let mut actions = String::new();
    if realm.passkeys {
        actions.push_str(r#"<button id="btn-invite-passkey" class="primary" type="button">Enroll Passkey &amp; Sign In</button>"#);
    }
    for p in &realm.oidc {
        let label = p.display_name.as_deref().unwrap_or(&p.id);
        let href = format!(
            "/__alakir_auth/oidc/{}/start?mode=invite",
            url_encode(&p.id),
        );
        actions.push_str(&format!(
            r#"<a class="btn" href="{}">Accept with {}</a>"#,
            escape_html(&href),
            escape_html(label)
        ));
    }
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>Accept Invite</title><style>{BASE_CSS}</style><script src=\"/__alakir_auth/assets/auth.js\" defer></script></head>\
         <body><main id=\"auth-root\" class=\"card\" data-next=\"/\"><h1>Accept Invite</h1><p class=\"sub\">{} ({})</p>{}<div id=\"status\"></div></main></body></html>",
        escape_html(email),
        escape_html(&realm.name.0),
        actions,
    )
}
