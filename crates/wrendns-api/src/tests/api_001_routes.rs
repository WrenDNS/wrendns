// SPDX-License-Identifier: AGPL-3.0-or-later
//! REQ: API-001, AGT-001 — the routes and the OpenAPI document are written apart from each other:
//! `.route(...)` by hand, `paths(...)` by hand. These tests hold them together, both ways:
//!
//! - every route and method the crate registers is in the document, or in [`UNDOCUMENTED`];
//! - every path and method of the document reaches a handler.
//!
//! The first reads the crate's source, from `lib.rs` along its `mod` lines, as Rust and not as
//! text. It knows a few ways to register a route. Any other one is an error and never skipped: teach
//! [`Routes`] the new form, or write the registration in a form it knows.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use syn::visit::Visit;
use syn::{Expr, Item, Lit, Stmt};
use tower::ServiceExt;

/// What is served and left out of the document on purpose, and why. An entry that no route needs
/// any more is an error.
const UNDOCUMENTED: &[(&str, &[&str], &str)] = &[
    ("/api/v1/openapi.json", &["get"], "the document itself"),
    (
        "/mcp",
        &["get", "post"],
        "the Model Context Protocol, whose tools have a catalog of their own",
    ),
    (
        "/.well-known/oauth-protected-resource",
        &["get"],
        "RFC 9728 fixes its form, and it is no part of `/api/v1`",
    ),
    (
        "/.well-known/oauth-protected-resource/mcp",
        &["get"],
        "the same for the resource `/mcp`",
    ),
    (
        "/api/v1/annotations",
        &["put", "delete"],
        "only there to refuse in words: change markers are never changed or deleted",
    ),
];

/// A path and a method, parameters without their names: `/a/{id}` and `/a/{*rest}` are `/a/{}`.
type Operation = (String, String);

fn operation(path: &str, method: &str) -> Operation {
    let mut p = String::new();
    let mut inside = false;
    for c in path.chars() {
        match c {
            '{' => {
                inside = true;
                p.push_str("{}");
            }
            '}' => inside = false,
            _ if inside => {}
            _ => p.push(c),
        }
    }
    (p, method.to_ascii_lowercase())
}

const METHODS: [&str; 8] = [
    "get", "post", "put", "delete", "patch", "head", "options", "trace",
];
/// Other ways to serve a path. None is in use, so none is understood.
const UNREAD: [&str; 4] = [
    "route_service",
    "nest",
    "nest_service",
    "method_not_allowed_fallback",
];

/// The registrations of one source file.
struct Routes<'a> {
    file: &'a str,
    found: BTreeSet<Operation>,
    unread: Vec<String>,
    /// The `let name = "text"` lines seen so far in the function at hand, and the file's constants.
    texts: BTreeMap<String, String>,
}

impl Routes<'_> {
    fn unread(&mut self, what: &str) {
        self.unread.push(format!("{}: {what}", self.file));
    }

    fn keep(&mut self, name: &syn::Ident, value: &Expr) {
        // A name that is given another value is not the text it was.
        match text(value) {
            Some(t) => self.texts.insert(name.to_string(), t),
            None => self.texts.remove(&name.to_string()),
        };
    }

    /// The path of a registration: a text, a name for one, or `format!` with such names inline.
    fn path(&self, e: &Expr) -> Result<String, String> {
        match e {
            Expr::Reference(r) => self.path(&r.expr),
            Expr::Paren(p) => self.path(&p.expr),
            Expr::Path(p) => p
                .path
                .get_ident()
                .and_then(|i| self.texts.get(&i.to_string()).cloned())
                .ok_or_else(|| "a path that is not a text here".to_owned()),
            Expr::Macro(m) if m.mac.path.is_ident("format") => {
                let f: syn::LitStr = m
                    .mac
                    .parse_body()
                    .map_err(|_| "a `format!` with arguments".to_owned())?;
                self.filled(&f.value())
            }
            _ => text(e).ok_or_else(|| "a path that is not a text".to_owned()),
        }
    }

    fn filled(&self, f: &str) -> Result<String, String> {
        let (mut out, mut rest) = (String::new(), f);
        while let Some(i) = rest.find(['{', '}']) {
            out.push_str(&rest[..i]);
            let brace = &rest[i..=i];
            rest = &rest[i + 1..];
            if let Some(r) = rest.strip_prefix(brace) {
                out.push_str(brace);
                rest = r;
                continue;
            }
            let known = rest
                .split_once('}')
                .and_then(|(name, r)| Some((self.texts.get(name)?, r)));
            let Some((value, r)) = known else {
                return Err(format!("`format!(\"{f}\")` with an unknown name"));
            };
            out.push_str(value);
            rest = r;
        }
        out.push_str(rest);
        Ok(out)
    }

    /// The methods of `get(a).post(b)`, with layers and merged method routers.
    fn methods(e: &Expr) -> Result<BTreeSet<String>, String> {
        match e {
            Expr::Paren(p) => Self::methods(&p.expr),
            Expr::Call(c) => {
                let Expr::Path(p) = &*c.func else {
                    return Err("a method router that is not a call by name".to_owned());
                };
                let name = p.path.segments.last().map(|s| s.ident.to_string());
                match name {
                    Some(n) if METHODS.contains(&n.as_str()) => Ok(BTreeSet::from([n])),
                    n => Err(format!("`{}(...)` as a method", n.unwrap_or_default())),
                }
            }
            Expr::MethodCall(c) => {
                let mut out = Self::methods(&c.receiver)?;
                let name = c.method.to_string();
                match name.as_str() {
                    m if METHODS.contains(&m) => {
                        out.insert(name);
                    }
                    "merge" if c.args.len() == 1 => out.extend(Self::methods(&c.args[0])?),
                    "layer" | "route_layer" | "with_state" => {}
                    _ => return Err(format!("`.{name}(...)` on a method router")),
                }
                Ok(out)
            }
            _ => Err("a method router held in a name".to_owned()),
        }
    }

    /// A macro's inside is not Rust yet: a registration there would be missed.
    fn tokens(&mut self, t: proc_macro2::TokenStream) {
        let mut before: Option<String> = None;
        for tt in t {
            match tt {
                proc_macro2::TokenTree::Group(g) => {
                    if let Some(name) = &before
                        && (name == "route" || UNREAD.contains(&name.as_str()))
                    {
                        self.unread(&format!("`{name}(...)` inside a macro"));
                    }
                    before = None;
                    self.tokens(g.stream());
                }
                proc_macro2::TokenTree::Ident(i) => before = Some(i.to_string()),
                _ => before = None,
            }
        }
    }
}

fn text(e: &Expr) -> Option<String> {
    match e {
        Expr::Lit(l) => match &l.lit {
            Lit::Str(s) => Some(s.value()),
            _ => None,
        },
        _ => None,
    }
}

/// `#[cfg(test)]`, and nothing cleverer: a route under any other condition is read.
fn for_tests(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().is_ident("cfg") && a.parse_args::<syn::Ident>().is_ok_and(|i| i == "test")
    })
}

impl<'ast> Visit<'ast> for Routes<'_> {
    fn visit_item(&mut self, i: &'ast Item) {
        let attrs: &[syn::Attribute] = match i {
            Item::Fn(f) => &f.attrs,
            Item::Impl(f) => &f.attrs,
            Item::Mod(m) => &m.attrs,
            _ => &[],
        };
        if !for_tests(attrs) {
            syn::visit::visit_item(self, i);
        }
    }

    fn visit_block(&mut self, b: &'ast syn::Block) {
        let outer = self.texts.clone();
        for s in &b.stmts {
            syn::visit::visit_stmt(self, s);
            if let Stmt::Local(l) = s
                && let syn::Pat::Ident(name) = &l.pat
                && let Some(init) = &l.init
            {
                self.keep(&name.ident, &init.expr);
            }
        }
        self.texts = outer;
    }

    fn visit_expr_method_call(&mut self, c: &'ast syn::ExprMethodCall) {
        let name = c.method.to_string();
        if name == "route" {
            let read = if c.args.len() == 2 {
                self.path(&c.args[0])
                    .and_then(|p| Ok((Self::methods(&c.args[1])?, p)))
            } else {
                Err("`.route(...)` without a path and methods".to_owned())
            };
            match read {
                Ok((methods, p)) => self.found.extend(methods.iter().map(|m| operation(&p, m))),
                Err(why) => self.unread(&why),
            }
        } else if UNREAD.contains(&name.as_str()) {
            self.unread(&format!("`.{name}(...)`"));
        }
        syn::visit::visit_expr_method_call(self, c);
    }

    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        // `Router::route(r, ...)`, or the function handed on.
        let s: Vec<String> = p
            .path
            .segments
            .iter()
            .map(|s| s.ident.to_string())
            .collect();
        if let [.., on, name] = &s[..]
            && on == "Router"
            && (name == "route" || UNREAD.contains(&name.as_str()))
        {
            self.unread(&format!("`Router::{name}`"));
        }
        syn::visit::visit_expr_path(self, p);
    }

    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        self.tokens(m.tokens.clone());
    }
}

/// What `source` registers, and what could not be read of it.
fn read(file: &str, source: &str) -> (BTreeSet<Operation>, Vec<String>, syn::File) {
    let ast = syn::parse_file(source).unwrap_or_else(|e| panic!("{file}: {e}"));
    let mut r = Routes {
        file,
        found: BTreeSet::new(),
        unread: Vec::new(),
        texts: BTreeMap::new(),
    };
    for i in &ast.items {
        if let Item::Const(c) = i {
            r.keep(&c.ident, &c.expr);
        }
    }
    r.visit_file(&ast);
    (r.found, r.unread, ast)
}

/// Reads `file` and the files of its modules, those only tests have left out.
fn read_tree(
    file: &Path,
    children: &Path,
    found: &mut BTreeSet<Operation>,
    unread: &mut Vec<String>,
) -> usize {
    let source =
        std::fs::read_to_string(file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    let name = file.display().to_string();
    let (f, u, ast) = read(&name, &source);
    found.extend(f);
    unread.extend(u);
    modules(&ast.items, children, found, unread) + 1
}

fn modules(
    items: &[Item],
    dir: &Path,
    found: &mut BTreeSet<Operation>,
    unread: &mut Vec<String>,
) -> usize {
    let mut n = 0;
    for i in items {
        let Item::Mod(m) = i else { continue };
        if for_tests(&m.attrs) {
            continue;
        }
        let below = dir.join(m.ident.to_string());
        if let Some((_, inner)) = &m.content {
            n += modules(inner, &below, found, unread);
            continue;
        }
        if m.attrs.iter().any(|a| a.path().is_ident("path")) {
            unread.push(format!("`mod {}` with a `#[path]`", m.ident));
            continue;
        }
        let flat: PathBuf = below.with_extension("rs");
        let file = if flat.exists() {
            flat
        } else {
            below.join("mod.rs")
        };
        n += read_tree(&file, &below, found, unread);
    }
    n
}

fn documented(doc: &serde_json::Value) -> Vec<(String, String)> {
    doc["paths"]
        .as_object()
        .unwrap()
        .iter()
        .flat_map(|(path, ops)| {
            ops.as_object()
                .unwrap()
                .keys()
                .filter(|m| METHODS.contains(&m.as_str()))
                .map(|m| (path.clone(), m.clone()))
        })
        .collect()
}

/// What is wrong between the routes `found`, the document and the `exceptions`.
fn differences(
    found: &BTreeSet<Operation>,
    doc: &serde_json::Value,
    exceptions: &[(&str, &[&str], &str)],
) -> Vec<String> {
    let documented: BTreeSet<Operation> = documented(doc)
        .iter()
        .map(|(p, m)| operation(p, m))
        .collect();
    let excepted: BTreeSet<Operation> = exceptions
        .iter()
        .flat_map(|(p, ms, _)| ms.iter().map(|m| operation(p, m)))
        .collect();
    let say = |what: &'static str| move |(p, m): &Operation| format!("{m} {p}: {what}");
    let known: BTreeSet<Operation> = documented.union(&excepted).cloned().collect();
    let mut out: Vec<String> = found
        .difference(&known)
        .map(say("served, and not in the OpenAPI document"))
        .collect();
    out.extend(
        documented
            .difference(found)
            .map(say("in the OpenAPI document, and no route")),
    );
    out.extend(
        excepted
            .iter()
            .filter(|o| !found.contains(*o) || documented.contains(*o))
            .map(say("an exception that is not needed")),
    );
    out
}

/// The document's operations that no handler takes. Asked as the admin, since without credentials a
/// wrong method behind the sign-in answers 401 as a right one does; the backend is the tests' own, and
/// the ID in a path is nobody's.
async fn unanswered(app: &super::TestApp, doc: &serde_json::Value) -> Vec<String> {
    let mut out = Vec::new();
    for (path, method) in documented(doc) {
        let uri = operation(&path, &method).0.replace("{}", "no-such-id");
        let req = Request::builder()
            .method(method.to_ascii_uppercase().as_str())
            .uri(&uri)
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap();
        let resp = app.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        if status == StatusCode::METHOD_NOT_ALLOWED {
            out.push(format!(
                "{method} {path}: the path is served, not this method"
            ));
        } else if status == StatusCode::NOT_FOUND {
            // An event stream never ends, and is never a 404.
            let b = axum::body::to_bytes(resp.into_body(), 1 << 20)
                .await
                .unwrap();
            if String::from_utf8_lossy(&b).contains("no API route") {
                out.push(format!("{method} {path}: no route"));
            }
        }
    }
    // Had one of them ended the sign-in, those after it would have proved nothing.
    let (s, _, _) = super::get(app, "/api/v1/auth/me").await;
    assert_eq!(s, StatusCode::OK, "still signed in");
    out
}

fn document() -> serde_json::Value {
    serde_json::from_str(&crate::generated_openapi_document()).unwrap()
}

/// REQ: API-001 — every route of the crate is documented, and every documented one is registered.
#[test]
fn api_001_every_registered_route_is_documented() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut found, mut unread) = (BTreeSet::new(), Vec::new());
    let files = read_tree(&src.join("lib.rs"), &src, &mut found, &mut unread);
    assert_eq!(unread, [] as [String; 0], "routes this test can't read");
    assert!(files > 50, "{files} files read");
    assert_eq!(
        differences(&found, &document(), UNDOCUMENTED),
        [] as [String; 0]
    );
}

/// REQ: API-001 — every path and method of the document reaches a handler of the running router.
#[tokio::test]
async fn api_001_every_documented_operation_is_served() {
    let (app, _) = super::app();
    // While they are off, the Pi-hole paths answer as if they were not there (ADR-961).
    let (s, _, v) = super::send(
        &app,
        Request::post("/api/v1/pihole-api/token")
            .header("authorization", format!("Bearer {}", app.bearer))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    app.auth.pihole().set_enabled(true, super::NOW).unwrap();
    assert_eq!(unanswered(&app, &document()).await, [] as [String; 0]);
}

fn paths(ops: &[(&str, &str)]) -> serde_json::Value {
    let mut doc = serde_json::json!({ "paths": {} });
    for (path, method) in ops {
        doc["paths"][path][method] = serde_json::json!({});
    }
    doc
}

/// REQ: API-001 — the check finds what it is there for: a route nobody documented, a documented
/// path nobody serves, a wrong method, and an exception that is not needed any more.
#[test]
fn api_001_a_route_and_the_document_that_differ_are_found() {
    let (found, unread, _) = read(
        "a.rs",
        r#"
        const LIST: &str = "/api/v1/things";
        fn routes() -> Router {
            let one = "/api/v1/things/{id}";
            Router::new()
                .route(LIST, get(list).post(add).layer(x))
                .route(one, axum::routing::delete(remove))
                .route(&format!("{one}/{{part}}"), get(a).merge(put(b).route_layer(y)))
        }
        #[cfg(test)]
        mod tests {
            fn router() -> Router { Router::new().route("/only/a/test", get(x)) }
        }
        "#,
    );
    assert_eq!(unread, [] as [String; 0]);
    let all = [
        ("/api/v1/things", "get"),
        ("/api/v1/things", "post"),
        ("/api/v1/things/{thing}", "delete"),
        ("/api/v1/things/{id}/{part}", "get"),
        ("/api/v1/things/{id}/{part}", "put"),
    ];
    let none: [String; 0] = [];
    assert_eq!(differences(&found, &paths(&all), &[]), none);
    assert_eq!(
        differences(&found, &paths(&all[1..]), &[]),
        ["get /api/v1/things: served, and not in the OpenAPI document"]
    );
    let list: (&str, &[&str], &str) = ("/api/v1/things", &["get"], "a reason");
    assert_eq!(differences(&found, &paths(&all[1..]), &[list]), none);
    assert_eq!(
        differences(&found, &paths(&all), &[list]),
        ["get /api/v1/things: an exception that is not needed"]
    );
    let mut more = all.to_vec();
    more.extend([("/api/v1/gone", "get"), ("/api/v1/things", "patch")]);
    assert_eq!(
        differences(&found, &paths(&more), &[]),
        [
            "get /api/v1/gone: in the OpenAPI document, and no route",
            "patch /api/v1/things: in the OpenAPI document, and no route",
        ]
    );
}

/// REQ: API-001 — a registration in a form the test does not know is an error, not a gap.
#[test]
fn api_001_a_registration_that_cannot_be_read_is_an_error() {
    for (code, why) in [
        ("r.route(path(), get(a))", "a path that is not a text"),
        (
            "r.route(elsewhere, get(a))",
            "a path that is not a text here",
        ),
        (
            r#"r.route(&format!("{elsewhere}/x"), get(a))"#,
            "with an unknown name",
        ),
        (
            r#"r.route(&format!("{}/x", y), get(a))"#,
            "a `format!` with arguments",
        ),
        (r#"r.route("/x", methods)"#, "held in a name"),
        (r#"r.route("/x", any(a))"#, "`any(...)` as a method"),
        (
            r#"r.route("/x", get(a).on(f, b))"#,
            "`.on(...)` on a method router",
        ),
        (r#"r.route_service("/x", s)"#, "`.route_service(...)`"),
        (r#"r.nest("/x", other)"#, "`.nest(...)`"),
        (r#"Router::route(r, "/x", get(a))"#, "`Router::route`"),
        (r#"build!(r.route("/x", get(a)))"#, "inside a macro"),
        (
            r#"{ let p = "/x"; let p = p2(); r.route(p, get(a)) }"#,
            "not a text here",
        ),
    ] {
        let (found, unread, _) = read("a.rs", &format!("fn f() {{ {code}; }}"));
        assert_eq!(found, BTreeSet::new(), "{code}");
        assert_eq!(unread.len(), 1, "{code}: {unread:?}");
        assert!(unread[0].contains(why), "{code}: {unread:?}");
    }
}

/// REQ: API-001 — asked of a running router: a path that is not there, and a method that is not.
#[tokio::test]
async fn api_001_an_operation_without_a_handler_is_found() {
    let (app, _) = super::app();
    // In the order of the document: by path.
    let doc = paths(&[
        ("/api/v1/no-such-route/{id}", "get"),
        ("/api/v1/rules", "get"),
        ("/api/v1/rules", "delete"),
        ("/api/v1/auth/status", "post"),
    ]);
    assert_eq!(
        unanswered(&app, &doc).await,
        [
            "post /api/v1/auth/status: the path is served, not this method",
            "get /api/v1/no-such-route/{id}: no route",
            "delete /api/v1/rules: the path is served, not this method",
        ]
    );
}
