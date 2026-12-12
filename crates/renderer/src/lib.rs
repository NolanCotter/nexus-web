//! Terminal renderer: Page -> human-readable text.
//!
//! Pure function (`render_text`) suitable for snapshot tests. A graphical
//! renderer can reuse the same `Page` model later.
//!
//! Richer terminal output (Milestone E):
//! - word wrap at 80 columns (greedy, no hyphenation; over-long words overflow)
//! - numbered link references (`label [n]`) with a `Links:` footer index
//! - nested [`Component::Collection`] rendering as indented `- ` bullets
//! - [`Component::Image`] as an `[image: alt (content_id)]` placeholder
//! - [`Component::App`] as a capability-gated `(not executed)` placeholder
//!   listing the page's required capabilities — or, with
//!   [`render_text_with_app_outputs`], the executed output text supplied
//!   by an opt-in backend, in document order.

use nexus_content::{Capability, Component, LinkTarget, Page};

/// Terminal line width. Simple greedy word wrap, no hyphenation.
pub const WRAP_WIDTH: usize = 80;

/// Render a page to human-readable terminal text (pure function).
/// Apps render as `(not executed)` placeholders; use
/// [`render_text_with_app_outputs`] for executed output.
pub fn render_text(page: &Page) -> String {
    render_text_with_app_outputs(page, &[])
}

/// Render a page, substituting each `App` component (document order,
/// collections included) with the next entry of `app_outputs` — the
/// display text a backend produced for that app (its output, or its
/// `[error: …]` refusal). Apps beyond the supplied outputs fall back
/// to the `(not executed)` placeholder; extra outputs are ignored.
/// Pure: deciding whether any app runs is the caller's opt-in.
pub fn render_text_with_app_outputs(page: &Page, app_outputs: &[String]) -> String {
    let mut ctx = RenderCtx {
        caps: &page.capabilities,
        app_outputs,
        app_idx: 0,
        out: String::new(),
        links: Vec::new(),
    };

    ctx.out
        .push_str(&wrap_para(&page.metadata.title, "# ", "  ", WRAP_WIDTH));
    ctx.out.push_str(&format!(
        "@{} /{}  rev:{}\n\n",
        page.metadata.site, page.metadata.path, page.metadata.revision
    ));
    for c in &page.components {
        render_component(c, 0, false, &mut ctx);
    }
    if !ctx.links.is_empty() {
        ctx.out.push_str("Links:\n");
        for (i, target) in ctx.links.iter().enumerate() {
            ctx.out.push_str(&format!("  [{}] {}\n", i + 1, target));
        }
    }
    ctx.out
}

/// Mutable state threaded through the render walk: the page's declared
/// capabilities (for `App` placeholders) and the app-output cursor, plus
/// the accumulating output text and link index. Grouping these keeps
/// `render_component` within clippy's argument budget.
struct RenderCtx<'a> {
    caps: &'a [Capability],
    app_outputs: &'a [String],
    app_idx: usize,
    out: String,
    links: Vec<String>,
}

fn render_component(c: &Component, indent: usize, bulleted: bool, ctx: &mut RenderCtx<'_>) {
    let pad = "  ".repeat(indent);
    let first = if bulleted {
        format!("{pad}- ")
    } else {
        pad.clone()
    };
    let cont = if bulleted {
        format!("{pad}  ")
    } else {
        pad.clone()
    };
    match c {
        Component::Text { text } => {
            ctx.out
                .push_str(&wrap_para(text, &first, &cont, WRAP_WIDTH));
            if !bulleted {
                ctx.out.push('\n');
            }
        }
        Component::Heading { level, text } => {
            let marks = "#".repeat((*level).clamp(1, 6) as usize);
            ctx.out.push_str(&wrap_para(
                &format!("{marks} {text}"),
                &first,
                &cont,
                WRAP_WIDTH,
            ));
            if !bulleted {
                ctx.out.push('\n');
            }
        }
        Component::Image { alt, content_id } => {
            ctx.out.push_str(&wrap_para(
                &format!("[image: {alt} ({content_id})]"),
                &first,
                &cont,
                WRAP_WIDTH,
            ));
            if !bulleted {
                ctx.out.push('\n');
            }
        }
        Component::Link { label, target } => {
            ctx.links.push(fmt_target(target));
            let n = ctx.links.len();
            ctx.out.push_str(&wrap_para(
                &format!("{label} [{n}]"),
                &first,
                &cont,
                WRAP_WIDTH,
            ));
            if !bulleted {
                ctx.out.push('\n');
            }
        }
        Component::Collection { items } => {
            for item in items {
                match item {
                    Component::Collection { .. } => render_component(item, indent + 1, false, ctx),
                    _ => render_component(item, indent + 1, true, ctx),
                }
            }
            // Blank line after a top-level list; nested lists stay tight.
            if indent == 0 && !bulleted {
                ctx.out.push('\n');
            }
        }
        Component::App { app_id, props } => {
            if let Some(output) = ctx.app_outputs.get(ctx.app_idx) {
                ctx.app_idx += 1;
                ctx.out.push_str(&wrap_para(
                    &format!("[app:{app_id}]"),
                    &first,
                    &cont,
                    WRAP_WIDTH,
                ));
                let sub = format!("{cont}  ");
                for line in output.lines() {
                    ctx.out.push_str(&wrap_para(line, &sub, &sub, WRAP_WIDTH));
                }
                if !bulleted {
                    ctx.out.push('\n');
                }
                return;
            }
            ctx.out.push_str(&wrap_para(
                &format!("[app:{app_id}] (not executed)"),
                &first,
                &cont,
                WRAP_WIDTH,
            ));
            let sub = format!("{cont}  ");
            let req = if ctx.caps.is_empty() {
                "none".to_string()
            } else {
                ctx.caps
                    .iter()
                    .map(fmt_capability)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            ctx.out.push_str(&wrap_para(
                &format!("requires: {req}"),
                &sub,
                &sub,
                WRAP_WIDTH,
            ));
            if !props.is_null() {
                ctx.out.push_str(&wrap_para(
                    &format!("props: {props}"),
                    &sub,
                    &sub,
                    WRAP_WIDTH,
                ));
            }
            if !bulleted {
                ctx.out.push('\n');
            }
        }
    }
}

fn fmt_target(t: &LinkTarget) -> String {
    match t {
        LinkTarget::Page { site, path } => format!("{site}/{path}"),
        LinkTarget::External { hint } => format!("external: {hint}"),
        LinkTarget::Action { action_id } => format!("action: {action_id}"),
    }
}

fn fmt_capability(c: &Capability) -> String {
    match c {
        Capability::Storage { max_kb } => format!("storage({max_kb}KB)"),
        Capability::Network { hosts } => {
            if hosts.is_empty() {
                "network(none)".to_string()
            } else {
                format!("network({})", hosts.join(","))
            }
        }
        Capability::Notify => "notify".to_string(),
        Capability::Audio => "audio".to_string(),
        Capability::Camera => "camera".to_string(),
        Capability::Microphone => "microphone".to_string(),
    }
}

/// Greedy word wrap: `first` prefixes the first line, `cont` prefixes the
/// rest. Words are never split (no hyphenation); a single over-long word
/// overflows its line. Returns text ending in exactly one `\n`.
fn wrap_para(text: &str, first: &str, cont: &str, width: usize) -> String {
    let width = width.max(first.len() + 10).max(cont.len() + 10);
    let mut buf = String::from(first);
    let mut line_len = first.len();
    let mut fresh = true;
    for word in text.split_whitespace() {
        let w = word.chars().count();
        if fresh {
            buf.push_str(word);
            line_len += w;
            fresh = false;
        } else if line_len + 1 + w <= width {
            buf.push(' ');
            buf.push_str(word);
            line_len += 1 + w;
        } else {
            buf.push('\n');
            buf.push_str(cont);
            buf.push_str(word);
            line_len = cont.len() + w;
        }
    }
    if fresh {
        // Empty or whitespace-only input: avoid a dangling prefix.
        buf = buf.trim_end().to_string();
    }
    buf.push('\n');
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_content::{Metadata, Page};
    use serde_json::json;

    fn page() -> Page {
        Page {
            metadata: Metadata {
                schema: 1,
                site: "example".into(),
                path: "home".into(),
                title: "Example".into(),
                revision: 1,
            },
            components: vec![
                Component::Heading {
                    level: 1,
                    text: "Hi".into(),
                },
                Component::Text {
                    text: "Welcome to Nexus.".into(),
                },
            ],
            capabilities: vec![],
        }
    }

    fn link_page() -> Page {
        let mut p = page();
        p.components.push(Component::Link {
            label: "About".into(),
            target: LinkTarget::Page {
                site: "example".into(),
                path: "about".into(),
            },
        });
        p.components.push(Component::Link {
            label: "Docs".into(),
            target: LinkTarget::External {
                hint: "example.net/docs".into(),
            },
        });
        p
    }

    #[test]
    fn renders_title_and_body() {
        let s = render_text(&page());
        assert!(s.contains("Example"));
        assert!(s.contains("Welcome to Nexus."));
    }

    #[test]
    fn renders_links() {
        let mut p = page();
        p.components.push(Component::Link {
            label: "About".into(),
            target: LinkTarget::Page {
                site: "example".into(),
                path: "about".into(),
            },
        });
        assert!(render_text(&p).contains("example/about"));
    }

    #[test]
    fn links_numbered_with_footer_snapshot() {
        let s = render_text(&link_page());
        let expected = "\
# Example
@example /home  rev:1

# Hi

Welcome to Nexus.

About [1]

Docs [2]

Links:
  [1] example/about
  [2] external: example.net/docs
";
        assert_eq!(s, expected);
    }

    #[test]
    fn wraps_long_text_at_80_cols() {
        let mut p = page();
        p.components = vec![Component::Text {
            text: "Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod \
                   tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam."
                .into(),
        }];
        let s = render_text(&p);
        for line in s.lines() {
            assert!(line.chars().count() <= 80, "overflow: {line:?}");
        }
        // Greedy wrap: second line starts a fresh 80-col budget.
        assert!(
            s.contains("\nincididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam.\n")
        );
    }

    #[test]
    fn long_word_overflows_without_hyphenation() {
        let mut p = page();
        let word = "x".repeat(100);
        p.components = vec![Component::Text {
            text: format!("hi {word}"),
        }];
        let s = render_text(&p);
        assert!(s.contains(&word), "long word must survive unsplit");
    }

    #[test]
    fn nested_collections_render_as_bullets_snapshot() {
        let mut p = page();
        p.components = vec![Component::Collection {
            items: vec![
                Component::Text {
                    text: "First".into(),
                },
                Component::Collection {
                    items: vec![
                        Component::Text {
                            text: "Nested one".into(),
                        },
                        Component::Link {
                            label: "Nested link".into(),
                            target: LinkTarget::Page {
                                site: "example".into(),
                                path: "about".into(),
                            },
                        },
                    ],
                },
            ],
        }];
        let s = render_text(&p);
        let expected = "\
# Example
@example /home  rev:1

  - First
    - Nested one
    - Nested link [1]

Links:
  [1] example/about
";
        assert_eq!(s, expected);
    }

    #[test]
    fn image_placeholder_snapshot() {
        let mut p = page();
        p.components = vec![Component::Image {
            content_id: format!("b3:{}", "ab".repeat(32)),
            alt: "Demo image".into(),
        }];
        let s = render_text(&p);
        // Long alt+id wraps (greedy, no hyphenation); both parts survive.
        assert!(s.contains("Demo image"));
        assert!(s.contains(&"ab".repeat(32)));
        assert!(s.contains("[image:"));
    }

    #[test]
    fn app_placeholder_gated_on_capabilities_snapshot() {
        let mut p = page();
        p.capabilities = vec![Capability::Storage { max_kb: 512 }, Capability::Notify];
        p.components = vec![Component::App {
            app_id: "counter".into(),
            props: json!({"start": 3}),
        }];
        let s = render_text(&p);
        let expected = "\
# Example
@example /home  rev:1

[app:counter] (not executed)
  requires: storage(512KB), notify
  props: {\"start\":3}

";
        assert_eq!(s, expected);
    }

    #[test]
    fn app_without_capabilities_requires_none() {
        let mut p = page();
        p.components = vec![Component::App {
            app_id: "clock".into(),
            props: serde_json::Value::Null,
        }];
        let s = render_text(&p);
        assert!(s.contains("[app:clock] (not executed)"));
        assert!(s.contains("requires: none"));
        assert!(!s.contains("props:"));
    }

    #[test]
    fn executed_app_outputs_render_in_order_snapshot() {
        let mut p = page();
        p.capabilities = vec![Capability::Storage { max_kb: 512 }, Capability::Notify];
        p.components = vec![
            Component::App {
                app_id: "counter".into(),
                props: json!({"start": 3}),
            },
            Component::App {
                app_id: "expr".into(),
                props: json!({"expr": "start * 2 + 1", "start": 3}),
            },
        ];
        let s = render_text_with_app_outputs(&p, &["3\n4\n5".into(), "7".into()]);
        let expected = "\
# Example
@example /home  rev:1

[app:counter]
  3
  4
  5

[app:expr]
  7

";
        assert_eq!(s, expected);
        // The pure path still shows the placeholder for the same page.
        assert!(render_text(&p).contains("(not executed)"));
    }

    #[test]
    fn executed_outputs_follow_nested_document_order_with_fallback() {
        let mut p = page();
        p.components = vec![
            Component::Collection {
                items: vec![
                    Component::App {
                        app_id: "echo".into(),
                        props: json!({"text": "one"}),
                    },
                    Component::Collection {
                        items: vec![Component::App {
                            app_id: "echo".into(),
                            props: json!({"text": "two"}),
                        }],
                    },
                ],
            },
            Component::App {
                app_id: "echo".into(),
                props: json!({"text": "three"}),
            },
        ];
        // Only two outputs supplied: the third app keeps its placeholder.
        let s = render_text_with_app_outputs(&p, &["one".into(), "two".into()]);
        let i1 = s.find("one").expect("first output");
        let i2 = s.find("two").expect("second output");
        let i3 = s.find("(not executed)").expect("placeholder fallback");
        assert!(i1 < i2 && i2 < i3, "{s}");
    }

    #[test]
    fn heading_levels_snapshot() {
        let mut p = page();
        p.components = vec![
            Component::Heading {
                level: 1,
                text: "One".into(),
            },
            Component::Heading {
                level: 2,
                text: "Two".into(),
            },
            Component::Heading {
                level: 3,
                text: "Three".into(),
            },
        ];
        let s = render_text(&p);
        assert!(s.contains("# One\n"));
        assert!(s.contains("## Two\n"));
        assert!(s.contains("### Three\n"));
    }
}
