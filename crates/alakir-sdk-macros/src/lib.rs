//! Procedural macros for Alakir's True Elm Rust/Wasm SDK:
//! - `#[derive(Msg)]`: derives `alakir_sdk::ElmMsg` with typed HTTP routing, Call/Cast decoding,
//!   Alarm dispatch, and compile-time checked `#[effect]` continuations (`Msg::on_<variant>`).
//! - `#[actor]`: placed on `impl ElmActor for MyActor`, bridges it seamlessly to `alakir_sdk::Actor`
//!   so `export_worker!` and `TestHarness` work with zero wrapper types.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use syn::{Attribute, Data, DeriveInput, Fields, Ident, ItemImpl, LitStr, Type, parse_macro_input};

/// Bridge an `impl ElmActor for MyActor` block to `alakir_sdk::Actor` automatically.
#[proc_macro_attribute]
pub fn actor(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let impl_block = parse_macro_input!(item as ItemImpl);
    let self_ty = &impl_block.self_ty;
    let (impl_generics, _, where_clause) = impl_block.generics.split_for_impl();

    let expanded = quote! {
        #impl_block

        impl #impl_generics ::alakir_sdk::Actor for #self_ty #where_clause {
            type State = ::alakir_sdk::ElmEnvelope<
                <Self as ::alakir_sdk::ElmActor>::State,
                <<Self as ::alakir_sdk::ElmActor>::Msg as ::alakir_sdk::ElmMsg>::Continuation,
            >;

            fn update(
                state: Self::State,
                msg: ::alakir_sdk::Msg,
                ctx: &mut ::alakir_sdk::Ctx,
            ) -> (Self::State, ::std::vec::Vec<::alakir_sdk::Cmd>) {
                ::alakir_sdk::dispatch_elm_update::<Self>(state, msg, ctx)
            }

            fn view(
                state: &Self::State,
                req: ::alakir_sdk::HttpRequest,
                ctx: &mut ::alakir_sdk::ViewCtx,
            ) -> ::core::option::Option<::alakir_sdk::HttpResponse> {
                ::alakir_sdk::dispatch_elm_view::<Self>(state, req, ctx)
            }

            fn decode_state(raw: &[u8]) -> Self::State {
                ::alakir_sdk::decode_elm_envelope(raw)
            }
        }
    };
    expanded.into()
}

/// Derive `alakir_sdk::ElmMsg` for a domain message enum.
#[proc_macro_derive(
    Msg,
    attributes(http, http_fallback, call, cast, alarm, effect, body, result)
)]
pub fn derive_msg(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand_derive_msg(&input) {
        Ok(ts) => ts.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

fn expand_derive_msg(input: &DeriveInput) -> syn::Result<TokenStream2> {
    if !input.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "#[derive(Msg)] does not support generic enums",
        ));
    }
    let enum_ident = &input.ident;
    let vis = &input.vis;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let Data::Enum(data_enum) = &input.data else {
        return Err(syn::Error::new_spanned(
            input,
            "#[derive(Msg)] can only be applied to an enum",
        ));
    };

    let mut http_arms = Vec::new();
    let mut http_fallback_arm: Option<TokenStream2> = None;
    let mut call_variants = Vec::new();
    let mut cast_variants = Vec::new();
    let mut alarm_exact_arms = Vec::new();
    let mut alarm_catchall_arm: Option<TokenStream2> = None;

    let mut cont_variants = Vec::new();
    let mut cont_constructors = Vec::new();
    let mut effect_match_arms = Vec::new();

    let cont_ident = format_ident!("__AlakirCont_{}", enum_ident);

    for v in &data_enum.variants {
        let kind_attrs: Vec<&Attribute> = v
            .attrs
            .iter()
            .filter(|a| {
                matches!(
                    a.path().get_ident().map(Ident::to_string).as_deref(),
                    Some("http" | "http_fallback" | "call" | "cast" | "alarm" | "effect")
                )
            })
            .collect();
        if kind_attrs.len() > 1 {
            return Err(syn::Error::new_spanned(
                kind_attrs[1],
                "each #[derive(Msg)] variant may have at most one routing attribute (#[http], #[http_fallback], #[call], #[cast], #[alarm], or #[effect])",
            ));
        }
        let Some(attr) = kind_attrs.first().copied() else {
            continue;
        };
        if attr.path().is_ident("http") {
            let pattern: LitStr = attr.parse_args()?;
            http_arms.push(gen_http_route_arm(v, &pattern)?);
        } else if attr.path().is_ident("http_fallback") {
            if http_fallback_arm.is_some() {
                return Err(syn::Error::new_spanned(
                    v,
                    "duplicate #[http_fallback] variant",
                ));
            }
            http_fallback_arm = Some(gen_http_fallback_arm(v)?);
        } else if attr.path().is_ident("call") {
            call_variants.push(v);
        } else if attr.path().is_ident("cast") {
            cast_variants.push(v);
        } else if attr.path().is_ident("alarm") {
            if attr.meta.require_path_only().is_ok() {
                if alarm_catchall_arm.is_some() {
                    return Err(syn::Error::new_spanned(v, "duplicate catch-all #[alarm]"));
                }
                alarm_catchall_arm = Some(gen_alarm_arm(v, None)?);
            } else {
                let tag: LitStr = attr.parse_args()?;
                alarm_exact_arms.push(gen_alarm_arm(v, Some(&tag))?);
            }
        } else if attr.path().is_ident("effect") {
            let (cv, ctor, arm) = gen_effect_variant(enum_ident, &cont_ident, v)?;
            cont_variants.push(cv);
            cont_constructors.push(ctor);
            effect_match_arms.push(arm);
        }
    }

    let (cont_type_def, cont_ty, from_effect_body) = if cont_variants.is_empty() {
        (
            quote! {},
            quote! { () },
            quote! {
                let _ = (cont, __alakir_output);
                unreachable!("no #[effect] variants declared on this Msg")
            },
        )
    } else {
        (
            quote! {
                #[doc(hidden)]
                #[allow(non_camel_case_types)]
                #[derive(::serde::Serialize, ::serde::Deserialize)]
                #vis enum #cont_ident {
                    #(#cont_variants,)*
                }
            },
            quote! { #cont_ident },
            quote! {
                match cont {
                    #(#effect_match_arms)*
                }
            },
        )
    };

    let http_body = {
        let fallback = http_fallback_arm.unwrap_or_else(|| {
            quote! {
                ::alakir_sdk::DecodedMsg::Ignore
            }
        });
        quote! {
            #(#http_arms)*
            #fallback
        }
    };

    let (call_helper_def, call_body) = gen_call_dispatch(enum_ident, &call_variants)?;
    let (cast_helper_def, cast_body) = gen_cast_dispatch(enum_ident, &cast_variants)?;

    let alarm_body = {
        let fallback = alarm_catchall_arm.unwrap_or_else(|| {
            quote! { ::alakir_sdk::DecodedMsg::Ignore }
        });
        quote! {
            #(#alarm_exact_arms)*
            #fallback
        }
    };

    let ctor_impl = if cont_constructors.is_empty() {
        quote! {}
    } else {
        quote! {
            impl #impl_generics #enum_ident #ty_generics #where_clause {
                #(#cont_constructors)*
            }
        }
    };

    Ok(quote! {
        #cont_type_def
        #call_helper_def
        #cast_helper_def
        #ctor_impl

        impl #impl_generics ::alakir_sdk::ElmMsg for #enum_ident #ty_generics #where_clause {
            type Continuation = #cont_ty;

            fn from_msg(raw: ::alakir_sdk::Msg) -> ::alakir_sdk::DecodedMsg<Self> {
                match raw {
                    ::alakir_sdk::Msg::Http(__alakir_req) => {
                        #http_body
                    }
                    ::alakir_sdk::Msg::Call { call_id: __alakir_call_id, payload: __alakir_payload, .. } => {
                        #call_body
                    }
                    ::alakir_sdk::Msg::Cast { payload: __alakir_payload, .. }
                    | ::alakir_sdk::Msg::Actor { payload: __alakir_payload, .. } => {
                        #cast_body
                    }
                    ::alakir_sdk::Msg::Alarm { tag: __alakir_tag, fired_at_ms: __alakir_fired_at_ms } => {
                        #alarm_body
                    }
                    ::alakir_sdk::Msg::EffectResult { .. } => ::alakir_sdk::DecodedMsg::Ignore,
                }
            }

            fn from_effect(cont: Self::Continuation, __alakir_output: ::alakir_sdk::EffectOutput) -> Self {
                #from_effect_body
            }
        }
    })
}

fn find_attr<'a>(attrs: &'a [Attribute], name: &str) -> Option<&'a Attribute> {
    attrs.iter().find(|a| a.path().is_ident(name))
}

fn type_last_ident(ty: &Type) -> Option<String> {
    let Type::Path(tp) = ty else {
        return None;
    };
    tp.path.segments.last().map(|s| s.ident.to_string())
}

fn is_http_reply(ty: &Type) -> bool {
    type_last_ident(ty).as_deref() == Some("HttpReply")
}

fn is_http_request(ty: &Type) -> bool {
    type_last_ident(ty).as_deref() == Some("HttpRequest")
}

fn is_reply_token(ty: &Type) -> bool {
    type_last_ident(ty).as_deref() == Some("Reply")
}

fn parse_route_pattern(pat: &LitStr) -> syn::Result<(String, String, Vec<String>)> {
    let raw = pat.value();
    let mut parts = raw.split_whitespace();
    let Some(first) = parts.next() else {
        return Err(syn::Error::new_spanned(
            pat,
            "#[http(\"METHOD /path\")] cannot be empty",
        ));
    };
    let (method, path) = match parts.next() {
        Some(p) => (first.to_string(), p.to_string()),
        None => ("*".to_string(), first.to_string()),
    };
    if parts.next().is_some() {
        return Err(syn::Error::new_spanned(
            pat,
            "#[http(...)] expects \"METHOD /path\" or \"/path\"",
        ));
    }
    let mut params = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            if name.is_empty() {
                return Err(syn::Error::new_spanned(
                    pat,
                    "empty path parameter `{}` in #[http(...)] route",
                ));
            }
            if params.iter().any(|p| p == name) {
                return Err(syn::Error::new_spanned(
                    pat,
                    format!("duplicate path parameter `{{{name}}}` in #[http(...)] route"),
                ));
            }
            params.push(name.to_string());
        }
    }
    Ok((method, path, params))
}

fn gen_http_route_arm(v: &syn::Variant, pat: &LitStr) -> syn::Result<TokenStream2> {
    let v_ident = &v.ident;
    let (method, path, params) = parse_route_pattern(pat)?;

    let construct = match &v.fields {
        Fields::Unit => quote! {
            return ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident);
        },
        Fields::Unnamed(fields) => {
            let mut param_idx = 0usize;
            let mut bindings = Vec::new();
            let mut args = Vec::new();
            let need_req_clone = fields
                .unnamed
                .iter()
                .filter(|f| is_http_request(&f.ty))
                .count()
                > 1;
            for (idx, f) in fields.unnamed.iter().enumerate() {
                let tmp = format_ident!("__alakir_f_{idx}");
                let ty = &f.ty;
                if is_http_reply(ty) {
                    bindings
                        .push(quote! { let #tmp = ::alakir_sdk::HttpReply::new(__alakir_req.id); });
                } else if is_http_request(ty) {
                    if need_req_clone {
                        bindings.push(quote! { let #tmp = __alakir_req.clone(); });
                    } else {
                        bindings.push(quote! { let #tmp = __alakir_req; });
                    }
                } else if find_attr(&f.attrs, "body").is_some() {
                    bindings.push(quote! {
                        let #tmp: #ty = match __alakir_req.json_body() {
                            ::core::result::Result::Ok(v) => v,
                            ::core::result::Result::Err(e) => {
                                return ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                    ::alakir_sdk::Cmd::reply_http(
                                        __alakir_req.id,
                                        ::alakir_sdk::HttpResponse::text(400, ::std::format!("invalid request body: {e}")),
                                    )
                                ]);
                            }
                        };
                    });
                } else if param_idx < params.len() {
                    let pname = &params[param_idx];
                    param_idx += 1;
                    bindings.push(quote! {
                        let #tmp: #ty = match __alakir_captures.iter().find(|(k, _)| k == #pname).map(|(_, v)| v.as_str()).unwrap_or("").parse() {
                            ::core::result::Result::Ok(v) => v,
                            ::core::result::Result::Err(e) => {
                                return ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                    ::alakir_sdk::Cmd::reply_http(
                                        __alakir_req.id,
                                        ::alakir_sdk::HttpResponse::text(400, ::std::format!("invalid path parameter '{}': {e}", #pname)),
                                    )
                                ]);
                            }
                        };
                    });
                } else {
                    return Err(syn::Error::new_spanned(
                        f,
                        "unrecognized #[http] tuple field; mark JSON body with #[body] or match a {param} in the route",
                    ));
                }
                args.push(tmp);
            }
            // Ensure `__alakir_req` is moved AFTER any `__alakir_req.id` / `__alakir_req.json_body()` uses.
            let mut non_req_bindings = Vec::new();
            let mut req_bindings = Vec::new();
            for (f, b) in fields.unnamed.iter().zip(bindings) {
                if is_http_request(&f.ty) {
                    req_bindings.push(b);
                } else {
                    non_req_bindings.push(b);
                }
            }
            quote! {
                #(#non_req_bindings)*
                #(#req_bindings)*
                return ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(#(#args),*));
            }
        }
        Fields::Named(fields) => {
            let mut non_req_bindings = Vec::new();
            let mut req_bindings = Vec::new();
            let mut field_inits = Vec::new();
            let need_req_clone = fields
                .named
                .iter()
                .filter(|f| is_http_request(&f.ty))
                .count()
                > 1;
            for (idx, f) in fields.named.iter().enumerate() {
                let ident = f.ident.as_ref().unwrap();
                let tmp = format_ident!("__alakir_f_{idx}");
                let ty = &f.ty;
                if is_http_reply(ty) {
                    non_req_bindings
                        .push(quote! { let #tmp = ::alakir_sdk::HttpReply::new(__alakir_req.id); });
                } else if is_http_request(ty) {
                    if need_req_clone {
                        req_bindings.push(quote! { let #tmp = __alakir_req.clone(); });
                    } else {
                        req_bindings.push(quote! { let #tmp = __alakir_req; });
                    }
                } else if find_attr(&f.attrs, "body").is_some() {
                    non_req_bindings.push(quote! {
                        let #tmp: #ty = match __alakir_req.json_body() {
                            ::core::result::Result::Ok(v) => v,
                            ::core::result::Result::Err(e) => {
                                return ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                    ::alakir_sdk::Cmd::reply_http(
                                        __alakir_req.id,
                                        ::alakir_sdk::HttpResponse::text(400, ::std::format!("invalid request body: {e}")),
                                    )
                                ]);
                            }
                        };
                    });
                } else {
                    let pname = ident.to_string();
                    if !params.iter().any(|p| p == &pname) {
                        return Err(syn::Error::new_spanned(
                            f,
                            format!(
                                "field `{pname}` is not in route `{path}` and not marked #[body]"
                            ),
                        ));
                    }
                    non_req_bindings.push(quote! {
                        let #tmp: #ty = match __alakir_captures.iter().find(|(k, _)| k == #pname).map(|(_, v)| v.as_str()).unwrap_or("").parse() {
                            ::core::result::Result::Ok(v) => v,
                            ::core::result::Result::Err(e) => {
                                return ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                    ::alakir_sdk::Cmd::reply_http(
                                        __alakir_req.id,
                                        ::alakir_sdk::HttpResponse::text(400, ::std::format!("invalid path parameter '{}': {e}", #pname)),
                                    )
                                ]);
                            }
                        };
                    });
                }
                field_inits.push(quote! { #ident: #tmp });
            }
            quote! {
                #(#non_req_bindings)*
                #(#req_bindings)*
                return ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident { #(#field_inits),* });
            }
        }
    };

    Ok(quote! {
        if let ::core::option::Option::Some(__alakir_captures) =
            ::alakir_sdk::match_http_route(&__alakir_req.method, &__alakir_req.path, #method, #path)
        {
            #construct
        }
    })
}

fn gen_http_fallback_arm(v: &syn::Variant) -> syn::Result<TokenStream2> {
    let v_ident = &v.ident;
    match &v.fields {
        Fields::Unit => Ok(quote! { ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident) }),
        Fields::Unnamed(fields) => {
            let mut pre = Vec::new();
            let mut req_b = Vec::new();
            let mut args = Vec::new();
            let need_req_clone = fields
                .unnamed
                .iter()
                .filter(|f| is_http_request(&f.ty))
                .count()
                > 1;
            for (idx, f) in fields.unnamed.iter().enumerate() {
                let tmp = format_ident!("__alakir_fb_{idx}");
                if is_http_reply(&f.ty) {
                    pre.push(quote! { let #tmp = ::alakir_sdk::HttpReply::new(__alakir_req.id); });
                } else if is_http_request(&f.ty) {
                    if need_req_clone {
                        req_b.push(quote! { let #tmp = __alakir_req.clone(); });
                    } else {
                        req_b.push(quote! { let #tmp = __alakir_req; });
                    }
                } else {
                    return Err(syn::Error::new_spanned(
                        f,
                        "#[http_fallback] fields must be HttpRequest and/or HttpReply",
                    ));
                }
                args.push(tmp);
            }
            Ok(quote! {
                #(#pre)*
                #(#req_b)*
                ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(#(#args),*))
            })
        }
        Fields::Named(fields) => {
            let mut pre = Vec::new();
            let mut req_b = Vec::new();
            let mut inits = Vec::new();
            let need_req_clone = fields
                .named
                .iter()
                .filter(|f| is_http_request(&f.ty))
                .count()
                > 1;
            for (idx, f) in fields.named.iter().enumerate() {
                let ident = f.ident.as_ref().unwrap();
                let tmp = format_ident!("__alakir_fb_{idx}");
                if is_http_reply(&f.ty) {
                    pre.push(quote! { let #tmp = ::alakir_sdk::HttpReply::new(__alakir_req.id); });
                } else if is_http_request(&f.ty) {
                    if need_req_clone {
                        req_b.push(quote! { let #tmp = __alakir_req.clone(); });
                    } else {
                        req_b.push(quote! { let #tmp = __alakir_req; });
                    }
                } else {
                    return Err(syn::Error::new_spanned(
                        f,
                        "#[http_fallback] fields must be HttpRequest and/or HttpReply",
                    ));
                }
                inits.push(quote! { #ident: #tmp });
            }
            Ok(quote! {
                #(#pre)*
                #(#req_b)*
                ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident { #(#inits),* })
            })
        }
    }
}

fn gen_call_dispatch(
    enum_ident: &Ident,
    variants: &[&syn::Variant],
) -> syn::Result<(TokenStream2, TokenStream2)> {
    if variants.is_empty() {
        return Ok((quote! {}, quote! { ::alakir_sdk::DecodedMsg::Ignore }));
    }

    if variants.len() == 1 {
        let v = variants[0];
        let v_ident = &v.ident;
        match &v.fields {
            Fields::Unnamed(fields) => {
                let mut payload_idx = None;
                let mut reply_idx = None;
                for (i, f) in fields.unnamed.iter().enumerate() {
                    if is_reply_token(&f.ty) {
                        reply_idx = Some(i);
                    } else if payload_idx.is_none() {
                        payload_idx = Some((i, &f.ty));
                    } else {
                        return Err(syn::Error::new_spanned(
                            f,
                            "single #[call] tuple variant supports at most one payload field plus Reply<T>",
                        ));
                    }
                }
                let body = match (payload_idx, reply_idx) {
                    (Some((p_i, p_ty)), Some(r_i)) => {
                        let args: Vec<TokenStream2> = (0..fields.unnamed.len())
                            .map(|i| {
                                if i == p_i {
                                    quote! { __val }
                                } else if i == r_i {
                                    quote! { ::alakir_sdk::Reply::new(__alakir_call_id) }
                                } else {
                                    unreachable!()
                                }
                            })
                            .collect();
                        quote! {
                            match ::serde_json::from_slice::<#p_ty>(&__alakir_payload) {
                                ::core::result::Result::Ok(__val) => {
                                    ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(#(#args),*))
                                }
                                ::core::result::Result::Err(e) => {
                                    ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                        ::alakir_sdk::Cmd::reply_call(
                                            __alakir_call_id,
                                            ::serde_json::to_vec(&::serde_json::json!({
                                                "error": ::std::format!("invalid call payload: {e}")
                                            })).unwrap_or_default(),
                                        )
                                    ])
                                }
                            }
                        }
                    }
                    (None, Some(_)) => quote! {
                        let _ = __alakir_payload;
                        ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(::alakir_sdk::Reply::new(__alakir_call_id)))
                    },
                    (Some((_, p_ty)), None) => quote! {
                        match ::serde_json::from_slice::<#p_ty>(&__alakir_payload) {
                            ::core::result::Result::Ok(__val) => {
                                ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(__val))
                            }
                            ::core::result::Result::Err(e) => {
                                ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                    ::alakir_sdk::Cmd::reply_call(
                                        __alakir_call_id,
                                        ::serde_json::to_vec(&::serde_json::json!({
                                            "error": ::std::format!("invalid call payload: {e}")
                                        })).unwrap_or_default(),
                                    )
                                ])
                            }
                        }
                    },
                    (None, None) => quote! {
                        let _ = (__alakir_call_id, __alakir_payload);
                        ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident())
                    },
                };
                return Ok((quote! {}, body));
            }
            Fields::Named(fields) => {
                let helper_ident = format_ident!("__AlakirCall_{}", enum_ident);
                let mut data_fields = Vec::new();
                let mut field_inits = Vec::new();
                for f in &fields.named {
                    let ident = f.ident.as_ref().unwrap();
                    let ty = &f.ty;
                    if is_reply_token(ty) {
                        field_inits
                            .push(quote! { #ident: ::alakir_sdk::Reply::new(__alakir_call_id) });
                    } else {
                        data_fields.push(quote! { #ident: #ty });
                        field_inits.push(quote! { #ident: __val.#ident });
                    }
                }
                if data_fields.is_empty() {
                    return Ok((
                        quote! {},
                        quote! {
                            let _ = __alakir_payload;
                            ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident { #(#field_inits),* })
                        },
                    ));
                }
                let helper = quote! {
                    #[doc(hidden)]
                    #[allow(non_camel_case_types)]
                    #[derive(::serde::Deserialize)]
                    struct #helper_ident {
                        #(#data_fields,)*
                    }
                };
                let body = quote! {
                    match ::serde_json::from_slice::<#helper_ident>(&__alakir_payload) {
                        ::core::result::Result::Ok(__val) => {
                            ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident { #(#field_inits),* })
                        }
                        ::core::result::Result::Err(e) => {
                            ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                                ::alakir_sdk::Cmd::reply_call(
                                    __alakir_call_id,
                                    ::serde_json::to_vec(&::serde_json::json!({
                                        "error": ::std::format!("invalid call payload: {e}")
                                    })).unwrap_or_default(),
                                )
                            ])
                        }
                    }
                };
                return Ok((helper, body));
            }
            Fields::Unit => {
                return Ok((
                    quote! {},
                    quote! {
                        let _ = (__alakir_call_id, __alakir_payload);
                        ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident)
                    },
                ));
            }
        }
    }

    // Multiple #[call] variants -> tagged wire enum!
    let helper_ident = format_ident!("__AlakirCall_{}", enum_ident);
    let mut helper_variants = Vec::new();
    let mut match_arms = Vec::new();
    for v in variants {
        let v_ident = &v.ident;
        match &v.fields {
            Fields::Unit => {
                helper_variants.push(quote! { #v_ident });
                match_arms.push(quote! { #helper_ident::#v_ident => Self::#v_ident });
            }
            Fields::Unnamed(fields) => {
                let mut payload_tys = Vec::new();
                let mut pat_idents = Vec::new();
                let mut construct_args = Vec::new();
                for (i, f) in fields.unnamed.iter().enumerate() {
                    if is_reply_token(&f.ty) {
                        construct_args.push(quote! { ::alakir_sdk::Reply::new(__alakir_call_id) });
                    } else {
                        let p = format_ident!("__alakir_p_{i}");
                        payload_tys.push(&f.ty);
                        pat_idents.push(p.clone());
                        construct_args.push(quote! { #p });
                    }
                }
                if payload_tys.is_empty() {
                    helper_variants.push(quote! { #v_ident });
                    match_arms.push(
                        quote! { #helper_ident::#v_ident => Self::#v_ident(#(#construct_args),*) },
                    );
                } else {
                    helper_variants.push(quote! { #v_ident(#(#payload_tys),*) });
                    match_arms.push(quote! { #helper_ident::#v_ident(#(#pat_idents),*) => Self::#v_ident(#(#construct_args),*) });
                }
            }
            Fields::Named(fields) => {
                let mut data_fields = Vec::new();
                let mut pat_names = Vec::new();
                let mut construct_fields = Vec::new();
                for (i, f) in fields.named.iter().enumerate() {
                    let ident = f.ident.as_ref().unwrap();
                    let ty = &f.ty;
                    if is_reply_token(ty) {
                        construct_fields
                            .push(quote! { #ident: ::alakir_sdk::Reply::new(__alakir_call_id) });
                    } else {
                        let tmp = format_ident!("__alakir_p_{i}");
                        data_fields.push(quote! { #ident: #ty });
                        pat_names.push(quote! { #ident: #tmp });
                        construct_fields.push(quote! { #ident: #tmp });
                    }
                }
                if data_fields.is_empty() {
                    helper_variants.push(quote! { #v_ident });
                    match_arms.push(quote! { #helper_ident::#v_ident => Self::#v_ident { #(#construct_fields),* } });
                } else {
                    helper_variants.push(quote! { #v_ident { #(#data_fields),* } });
                    match_arms.push(quote! { #helper_ident::#v_ident { #(#pat_names),* } => Self::#v_ident { #(#construct_fields),* } });
                }
            }
        }
    }

    let helper = quote! {
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        #[derive(::serde::Deserialize)]
        enum #helper_ident {
            #(#helper_variants,)*
        }
    };
    let body = quote! {
        match ::serde_json::from_slice::<#helper_ident>(&__alakir_payload) {
            ::core::result::Result::Ok(__decoded) => {
                ::alakir_sdk::DecodedMsg::Msg(match __decoded {
                    #(#match_arms,)*
                })
            }
            ::core::result::Result::Err(e) => {
                ::alakir_sdk::DecodedMsg::Immediate(::std::vec![
                    ::alakir_sdk::Cmd::reply_call(
                        __alakir_call_id,
                        ::serde_json::to_vec(&::serde_json::json!({
                            "error": ::std::format!("invalid call payload: {e}")
                        })).unwrap_or_default(),
                    )
                ])
            }
        }
    };
    Ok((helper, body))
}

fn gen_cast_dispatch(
    enum_ident: &Ident,
    variants: &[&syn::Variant],
) -> syn::Result<(TokenStream2, TokenStream2)> {
    if variants.is_empty() {
        return Ok((quote! {}, quote! { ::alakir_sdk::DecodedMsg::Ignore }));
    }

    if variants.len() == 1 {
        let v = variants[0];
        let v_ident = &v.ident;
        match &v.fields {
            Fields::Unit => {
                return Ok((
                    quote! {},
                    quote! {
                        let _ = __alakir_payload;
                        ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident)
                    },
                ));
            }
            Fields::Unnamed(fields) if fields.unnamed.len() == 1 => {
                let ty = &fields.unnamed[0].ty;
                return Ok((
                    quote! {},
                    quote! {
                        match ::serde_json::from_slice::<#ty>(&__alakir_payload) {
                            ::core::result::Result::Ok(__val) => {
                                ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(__val))
                            }
                            ::core::result::Result::Err(_) => ::alakir_sdk::DecodedMsg::Ignore,
                        }
                    },
                ));
            }
            Fields::Unnamed(fields) => {
                let tys: Vec<_> = fields.unnamed.iter().map(|f| &f.ty).collect();
                let idents: Vec<_> = (0..tys.len())
                    .map(|i| format_ident!("__alakir_c_{i}"))
                    .collect();
                return Ok((
                    quote! {},
                    quote! {
                        match ::serde_json::from_slice::<(#(#tys,)*)>(&__alakir_payload) {
                            ::core::result::Result::Ok((#(#idents,)*)) => {
                                ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident(#(#idents),*))
                            }
                            ::core::result::Result::Err(_) => ::alakir_sdk::DecodedMsg::Ignore,
                        }
                    },
                ));
            }
            Fields::Named(fields) => {
                let helper_ident = format_ident!("__AlakirCast_{}", enum_ident);
                let data_fields: Vec<_> = fields
                    .named
                    .iter()
                    .map(|f| {
                        let id = f.ident.as_ref().unwrap();
                        let ty = &f.ty;
                        quote! { #id: #ty }
                    })
                    .collect();
                let field_inits: Vec<_> = fields
                    .named
                    .iter()
                    .map(|f| {
                        let id = f.ident.as_ref().unwrap();
                        quote! { #id: __val.#id }
                    })
                    .collect();
                let helper = quote! {
                    #[doc(hidden)]
                    #[allow(non_camel_case_types)]
                    #[derive(::serde::Deserialize)]
                    struct #helper_ident {
                        #(#data_fields,)*
                    }
                };
                let body = quote! {
                    match ::serde_json::from_slice::<#helper_ident>(&__alakir_payload) {
                        ::core::result::Result::Ok(__val) => {
                            ::alakir_sdk::DecodedMsg::Msg(Self::#v_ident { #(#field_inits),* })
                        }
                        ::core::result::Result::Err(_) => ::alakir_sdk::DecodedMsg::Ignore,
                    }
                };
                return Ok((helper, body));
            }
        }
    }

    let helper_ident = format_ident!("__AlakirCast_{}", enum_ident);
    let mut helper_variants = Vec::new();
    let mut match_arms = Vec::new();
    for v in variants {
        let v_ident = &v.ident;
        match &v.fields {
            Fields::Unit => {
                helper_variants.push(quote! { #v_ident });
                match_arms.push(quote! { #helper_ident::#v_ident => Self::#v_ident });
            }
            Fields::Unnamed(fields) => {
                let tys: Vec<_> = fields.unnamed.iter().map(|f| &f.ty).collect();
                let pats: Vec<_> = (0..tys.len())
                    .map(|i| format_ident!("__alakir_c_{i}"))
                    .collect();
                helper_variants.push(quote! { #v_ident(#(#tys),*) });
                match_arms.push(
                    quote! { #helper_ident::#v_ident(#(#pats),*) => Self::#v_ident(#(#pats),*) },
                );
            }
            Fields::Named(fields) => {
                let defs: Vec<_> = fields
                    .named
                    .iter()
                    .map(|f| {
                        let id = f.ident.as_ref().unwrap();
                        let ty = &f.ty;
                        quote! { #id: #ty }
                    })
                    .collect();
                let pats: Vec<_> = fields
                    .named
                    .iter()
                    .map(|f| f.ident.as_ref().unwrap())
                    .collect();
                helper_variants.push(quote! { #v_ident { #(#defs),* } });
                match_arms.push(quote! { #helper_ident::#v_ident { #(#pats),* } => Self::#v_ident { #(#pats),* } });
            }
        }
    }

    let helper = quote! {
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        #[derive(::serde::Deserialize)]
        enum #helper_ident {
            #(#helper_variants,)*
        }
    };
    let body = quote! {
        match ::serde_json::from_slice::<#helper_ident>(&__alakir_payload) {
            ::core::result::Result::Ok(__decoded) => {
                ::alakir_sdk::DecodedMsg::Msg(match __decoded {
                    #(#match_arms,)*
                })
            }
            ::core::result::Result::Err(_) => ::alakir_sdk::DecodedMsg::Ignore,
        }
    };
    Ok((helper, body))
}

fn gen_alarm_arm(v: &syn::Variant, exact_tag: Option<&LitStr>) -> syn::Result<TokenStream2> {
    let v_ident = &v.ident;
    let construct = match &v.fields {
        Fields::Unit => quote! { Self::#v_ident },
        Fields::Unnamed(fields) => match fields.unnamed.len() {
            1 => {
                if type_last_ident(&fields.unnamed[0].ty).as_deref() == Some("u64") {
                    quote! { Self::#v_ident(__alakir_fired_at_ms) }
                } else {
                    quote! { Self::#v_ident(__alakir_tag) }
                }
            }
            2 => quote! { Self::#v_ident(__alakir_tag, __alakir_fired_at_ms) },
            _ => {
                return Err(syn::Error::new_spanned(
                    v,
                    "#[alarm] tuple variant supports (), (String,), (u64,), or (String, u64)",
                ));
            }
        },
        Fields::Named(fields) => {
            let mut inits = Vec::new();
            for f in &fields.named {
                let id = f.ident.as_ref().unwrap();
                match id.to_string().as_str() {
                    "tag" => inits.push(quote! { tag: __alakir_tag }),
                    "fired_at_ms" => inits.push(quote! { fired_at_ms: __alakir_fired_at_ms }),
                    other => {
                        return Err(syn::Error::new_spanned(
                            f,
                            format!("#[alarm] field `{other}` must be `tag` or `fired_at_ms`"),
                        ));
                    }
                }
            }
            quote! { Self::#v_ident { #(#inits),* } }
        }
    };

    if let Some(tag_lit) = exact_tag {
        Ok(quote! {
            if __alakir_tag == #tag_lit {
                return ::alakir_sdk::DecodedMsg::Msg(#construct);
            }
        })
    } else {
        Ok(quote! {
            ::alakir_sdk::DecodedMsg::Msg(#construct)
        })
    }
}

fn gen_effect_variant(
    _enum_ident: &Ident,
    cont_ident: &Ident,
    v: &syn::Variant,
) -> syn::Result<(TokenStream2, TokenStream2, TokenStream2)> {
    let v_ident = &v.ident;
    let fn_name = format_ident!("on_{}", to_snake_case(&v_ident.to_string()));

    match &v.fields {
        Fields::Unit => Err(syn::Error::new_spanned(
            v,
            "#[effect] variant must have at least one result field",
        )),
        Fields::Unnamed(fields) => {
            let len = fields.unnamed.len();
            if len == 0 {
                return Err(syn::Error::new_spanned(
                    v,
                    "#[effect] variant must have at least one result field",
                ));
            }
            let marked: Vec<usize> = fields
                .unnamed
                .iter()
                .enumerate()
                .filter_map(|(i, f)| find_attr(&f.attrs, "result").map(|_| i))
                .collect();
            if marked.len() > 1 {
                return Err(syn::Error::new_spanned(
                    &fields.unnamed[marked[1]],
                    "#[effect] variant may mark at most one field with #[result]",
                ));
            }
            let res_idx = marked.first().copied().unwrap_or(len - 1);
            let res_ty = &fields.unnamed[res_idx].ty;

            let mut cont_tys = Vec::new();
            let mut fn_params = Vec::new();
            let mut cont_ctor_args = Vec::new();
            let mut match_pats = Vec::new();
            let mut construct_args = Vec::new();

            for (i, f) in fields.unnamed.iter().enumerate() {
                if i == res_idx {
                    construct_args.push(quote! {
                        <#res_ty as ::alakir_sdk::FromEffectOutput>::from_effect_output(__alakir_output)
                    });
                } else {
                    let arg = format_ident!("arg_{i}");
                    let pat = format_ident!("__alakir_arg_{i}");
                    let ty = &f.ty;
                    cont_tys.push(ty);
                    fn_params.push(quote! { #arg: #ty });
                    cont_ctor_args.push(quote! { #arg });
                    match_pats.push(pat.clone());
                    construct_args.push(quote! { #pat });
                }
            }

            let cont_variant = if cont_tys.is_empty() {
                quote! { #v_ident }
            } else {
                quote! { #v_ident(#(#cont_tys),*) }
            };
            let cont_build = if cont_ctor_args.is_empty() {
                quote! { #cont_ident::#v_ident }
            } else {
                quote! { #cont_ident::#v_ident(#(#cont_ctor_args),*) }
            };
            let cont_pat = if match_pats.is_empty() {
                quote! { #cont_ident::#v_ident }
            } else {
                quote! { #cont_ident::#v_ident(#(#match_pats),*) }
            };

            let ctor = quote! {
                pub fn #fn_name(#(#fn_params),*) -> ::alakir_sdk::Expect<Self, #res_ty> {
                    ::alakir_sdk::Expect::new(#cont_build)
                }
            };
            let arm = quote! {
                #cont_pat => Self::#v_ident(#(#construct_args),*),
            };
            Ok((cont_variant, ctor, arm))
        }
        Fields::Named(fields) => {
            let len = fields.named.len();
            if len == 0 {
                return Err(syn::Error::new_spanned(
                    v,
                    "#[effect] variant must have at least one result field",
                ));
            }
            let marked: Vec<usize> = fields
                .named
                .iter()
                .enumerate()
                .filter_map(|(i, f)| find_attr(&f.attrs, "result").map(|_| i))
                .collect();
            if marked.len() > 1 {
                return Err(syn::Error::new_spanned(
                    &fields.named[marked[1]],
                    "#[effect] variant may mark at most one field with #[result]",
                ));
            }
            let res_idx = marked.first().copied().unwrap_or(len - 1);
            let res_field = &fields.named[res_idx];
            let res_ident = res_field.ident.as_ref().unwrap();
            let res_ty = &res_field.ty;

            let mut cont_defs = Vec::new();
            let mut fn_params = Vec::new();
            let mut cont_ctor_fields = Vec::new();
            let mut match_pats = Vec::new();
            let mut construct_fields = Vec::new();

            for (i, f) in fields.named.iter().enumerate() {
                let id = f.ident.as_ref().unwrap();
                let ty = &f.ty;
                if i == res_idx {
                    construct_fields.push(quote! {
                        #res_ident: <#res_ty as ::alakir_sdk::FromEffectOutput>::from_effect_output(__alakir_output)
                    });
                } else {
                    let pat = format_ident!("__alakir_e_{i}");
                    cont_defs.push(quote! { #id: #ty });
                    fn_params.push(quote! { #id: #ty });
                    cont_ctor_fields.push(quote! { #id });
                    match_pats.push(quote! { #id: #pat });
                    construct_fields.push(quote! { #id: #pat });
                }
            }

            let cont_variant = if cont_defs.is_empty() {
                quote! { #v_ident }
            } else {
                quote! { #v_ident { #(#cont_defs),* } }
            };
            let cont_build = if cont_ctor_fields.is_empty() {
                quote! { #cont_ident::#v_ident }
            } else {
                quote! { #cont_ident::#v_ident { #(#cont_ctor_fields),* } }
            };
            let cont_pat = if match_pats.is_empty() {
                quote! { #cont_ident::#v_ident }
            } else {
                quote! { #cont_ident::#v_ident { #(#match_pats),* } }
            };

            let ctor = quote! {
                pub fn #fn_name(#(#fn_params),*) -> ::alakir_sdk::Expect<Self, #res_ty> {
                    ::alakir_sdk::Expect::new(#cont_build)
                }
            };
            let arm = quote! {
                #cont_pat => Self::#v_ident { #(#construct_fields),* },
            };
            Ok((cont_variant, ctor, arm))
        }
    }
}

fn to_snake_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let chars: Vec<char> = s.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            if i > 0 {
                let prev_lower = chars[i - 1].is_lowercase() || chars[i - 1].is_ascii_digit();
                let next_lower = chars.get(i + 1).is_some_and(|n| n.is_lowercase());
                if prev_lower || next_lower {
                    out.push('_');
                }
            }
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else {
            out.push(c);
        }
    }
    if out.is_empty() {
        return Ident::new("effect", Span::call_site()).to_string();
    }
    out
}
