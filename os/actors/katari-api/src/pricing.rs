//! Gemini model allowlist, request body sanitizer, and exact microdollar cost accounting
//! ported directly from `katari-api` (`pricing.ts` + `gemini.ts`).

use crate::json::JsonValue;

pub const LIVE_MODEL: &str = "gemini-2.5-flash-native-audio-preview-12-2025";
/// Bounded to 15 KiB so `<path>\0<clean_body>` always fits strictly inside
/// `alakir_os_abi::MAX_USER_CMD_PAYLOAD_LEN` (`16 KiB`) before consuming quota.
pub const MAX_GEMINI_BODY_BYTES: usize = 15 * 1024;
pub const MAX_GEMINI_TURNS: usize = 4;
pub const MAX_OUTPUT_TOKENS: i64 = 2048;

pub const FREE_DAILY_LIVE_LIMIT: i64 = 3;
pub const FREE_DAILY_DRILL_LIMIT: i64 = 10;
pub const PRO_DAILY_LIVE_LIMIT: i64 = 60;
pub const PRO_DAILY_DRILL_LIMIT: i64 = 200;

pub const LIVE_COST_MICROS_PER_SEC: i64 = 384;
pub const PROVISIONAL_LIVE_COST_MICROS: i64 = 300 * LIVE_COST_MICROS_PER_SEC; // 115_200 (5 min)

pub const ALLOWED_GENERATE_MODELS: &[&str] = &[
    "gemini-2.5-flash",
    "gemini-2.5-flash-lite",
    "gemini-2.0-flash",
    "gemini-2.0-flash-lite",
];

pub fn is_allowed_generate_model(model: &str) -> bool {
    ALLOWED_GENERATE_MODELS.contains(&model)
}

/// Returns `(input_micros_per_1m_tokens, output_micros_per_1m_tokens)`.
pub fn model_token_rates_micros(model: &str) -> (i64, i64) {
    match model {
        "gemini-2.5-flash" => (300_000, 2_500_000),
        "gemini-2.5-flash-lite" => (100_000, 400_000),
        "gemini-2.0-flash" => (100_000, 400_000),
        "gemini-2.0-flash-lite" => (75_000, 300_000),
        _ => (300_000, 2_500_000),
    }
}

/// Server-side allowlisted subscription product catalog (`productId` -> price in microdollars).
/// Client-supplied prices are never trusted.
pub fn product_price_micros(product_id: &str) -> Option<i64> {
    match product_id {
        "com.katari.pro.monthly" => Some(9_990_000),
        "com.katari.pro.annual" => Some(79_990_000),
        _ => None,
    }
}

/// Compute exact cost in microdollars (1 USD = 1_000_000 micros), rounding up to >= 1 micro on non-zero usage.
pub fn compute_generate_cost_micros(model: &str, prompt_tokens: i64, output_tokens: i64) -> i64 {
    let p = prompt_tokens.max(0);
    let o = output_tokens.max(0);
    let (in_rate, out_rate) = model_token_rates_micros(model);
    let num = (p as i128)
        .saturating_mul(in_rate as i128)
        .saturating_add((o as i128).saturating_mul(out_rate as i128));
    if num <= 0 {
        return 0;
    }
    ((num + 999_999) / 1_000_000).min(i64::MAX as i128) as i64
}

pub fn compute_live_cost_micros(duration_secs: i64) -> i64 {
    duration_secs
        .clamp(0, 7200)
        .saturating_mul(LIVE_COST_MICROS_PER_SEC)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GeminiUsage {
    pub prompt_tokens: i64,
    pub output_tokens: i64,
    pub total_tokens: i64,
}

pub fn extract_usage_metadata(resp: &JsonValue) -> GeminiUsage {
    let Some(u) = resp.get("usageMetadata") else {
        return GeminiUsage::default();
    };
    let prompt_tokens = u.get_i64("promptTokenCount").unwrap_or(0).max(0);
    let output_tokens = u
        .get_i64("candidatesTokenCount")
        .or_else(|| u.get_i64("outputTokenCount"))
        .unwrap_or(0)
        .max(0);
    let total_tokens = u
        .get_i64("totalTokenCount")
        .unwrap_or(prompt_tokens.saturating_add(output_tokens))
        .max(0);
    GeminiUsage {
        prompt_tokens,
        output_tokens,
        total_tokens,
    }
}

fn sanitize_text_parts(parts: &[JsonValue]) -> Result<Vec<JsonValue>, &'static str> {
    if parts.is_empty() || parts.len() > 8 {
        return Err("parts must contain 1..=8 text entries");
    }
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        let Some(text) = part.get_str("text") else {
            return Err("only text parts are permitted");
        };
        if text.is_empty() || text.len() > 16_384 {
            return Err("text part length out of bounds");
        }
        out.push(JsonValue::Object(vec![(
            "text".to_string(),
            JsonValue::Str(text.to_string()),
        )]));
    }
    Ok(out)
}

/// Sanitize and rebuild an untrusted client Gemini `generateContent` request JSON object.
/// Strips arbitrary keys, tools, inline binary data, and clamps `maxOutputTokens`.
pub fn sanitize_gemini_body(raw_bytes: &[u8]) -> Result<String, &'static str> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_GEMINI_BODY_BYTES {
        return Err("request body size out of bounds");
    }
    let raw_str = core::str::from_utf8(raw_bytes).map_err(|_| "request body must be UTF-8")?;
    let val = crate::json::parse_json(raw_str).ok_or("invalid JSON body")?;
    let contents = val
        .get_array("contents")
        .ok_or("contents array is required")?;
    if contents.is_empty() || contents.len() > MAX_GEMINI_TURNS {
        return Err("contents must have 1..=4 turns");
    }

    let mut clean_contents = Vec::with_capacity(contents.len());
    for turn in contents {
        let role = turn.get_str("role").unwrap_or("user");
        if role != "user" && role != "model" {
            return Err("invalid content role");
        }
        let parts = turn
            .get_array("parts")
            .ok_or("each turn must include parts")?;
        let clean_parts = sanitize_text_parts(parts)?;
        clean_contents.push(JsonValue::Object(vec![
            ("role".to_string(), JsonValue::Str(role.to_string())),
            ("parts".to_string(), JsonValue::Array(clean_parts)),
        ]));
    }

    let mut root = vec![("contents".to_string(), JsonValue::Array(clean_contents))];

    if let Some(sys) = val.get("systemInstruction") {
        let parts = sys
            .get_array("parts")
            .ok_or("systemInstruction must include parts")?;
        let clean_parts = sanitize_text_parts(parts)?;
        root.push((
            "systemInstruction".to_string(),
            JsonValue::Object(vec![("parts".to_string(), JsonValue::Array(clean_parts))]),
        ));
    }

    // Always emit `generationConfig` with a bounded `maxOutputTokens` ceiling so clients
    // omitting `generationConfig` cannot unlock Gemini's 65K-token default output on 1 quota unit.
    let mut clean_cfg = Vec::new();
    if let Some(cfg) = val.get("generationConfig") {
        if let Some(temp) = cfg.get_f64("temperature") {
            let clamped = temp.clamp(0.0, 2.0);
            clean_cfg.push(("temperature".to_string(), JsonValue::Float(clamped)));
        }
        let max_tok = cfg
            .get_i64("maxOutputTokens")
            .unwrap_or(1024)
            .clamp(1, MAX_OUTPUT_TOKENS);
        clean_cfg.push(("maxOutputTokens".to_string(), JsonValue::Int(max_tok)));
        if let Some(mime) = cfg.get_str("responseMimeType")
            && (mime == "text/plain" || mime == "application/json")
        {
            clean_cfg.push((
                "responseMimeType".to_string(),
                JsonValue::Str(mime.to_string()),
            ));
        }
    } else {
        clean_cfg.push(("maxOutputTokens".to_string(), JsonValue::Int(1024)));
    }
    root.push(("generationConfig".to_string(), JsonValue::Object(clean_cfg)));

    let clean = JsonValue::Object(root).to_compact_json();
    if clean.len() > MAX_GEMINI_BODY_BYTES {
        return Err("sanitized request body exceeds 15 KiB");
    }
    Ok(clean)
}
