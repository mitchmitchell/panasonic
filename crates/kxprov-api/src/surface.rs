//! Declared HTTP and MCP surface (v2.8 N1). Mode/profile changes are root CLI only.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpStatus {
    Ok,
    NotFound,
    MethodNotAllowed,
}

#[derive(Debug, Clone, Copy)]
pub struct HttpRoute {
    pub method: HttpMethod,
    pub path: &'static str,
}

/// The web routes that read, plan, and apply a plan this session made (#39 (c)). A
/// segment written `{plan_id}` stands for any one segment. Approving and applying any
/// other way, and every path of [`HTTP_APPROVAL_APPLY_PATHS`], is not served on the web.
pub const HTTP_ROUTES: &[HttpRoute] = &[
    HttpRoute {
        method: HttpMethod::Get,
        path: "/",
    },
    HttpRoute {
        method: HttpMethod::Get,
        path: "/status",
    },
    HttpRoute {
        method: HttpMethod::Post,
        path: "/read",
    },
    HttpRoute {
        method: HttpMethod::Post,
        path: "/plan",
    },
    HttpRoute {
        method: HttpMethod::Post,
        path: "/api/plan",
    },
    HttpRoute {
        method: HttpMethod::Get,
        path: "/plan/{plan_id}/apply",
    },
    HttpRoute {
        method: HttpMethod::Post,
        path: "/plan/{plan_id}/apply",
    },
    HttpRoute {
        method: HttpMethod::Get,
        path: "/plan/{plan_id}/apply/status",
    },
    HttpRoute {
        method: HttpMethod::Get,
        path: "/calls",
    },
];

/// HTTP paths that approve or apply other than through the apply page; the web listener
/// must return 404 or 405 for them.
pub const HTTP_APPROVAL_APPLY_PATHS: &[&str] = &[
    "/apply",
    "/approval",
    "/approve-plan",
    "/api/apply",
    "/api/apply_plan",
    "/api/approval",
    "/api/approval/submit",
    "/api/approve",
    "/api/submit_approval",
];

/// Paths that must never switch mode or profile over HTTP (v2.8 N1).
pub const FORBIDDEN_MODE_PROFILE_HTTP: &[(&str, HttpMethod)] = &[
    ("/api/mode", HttpMethod::Post),
    ("/api/mode", HttpMethod::Put),
    ("/api/mode", HttpMethod::Patch),
    ("/api/profile", HttpMethod::Post),
    ("/api/profile", HttpMethod::Put),
    ("/api/profile", HttpMethod::Patch),
    ("/api/set_mode", HttpMethod::Post),
    ("/api/set_profile", HttpMethod::Post),
    ("/v1/mode", HttpMethod::Post),
    ("/v1/profile", HttpMethod::Post),
];

/// Planned MCP tools (v2.8 N1): no mode/profile tools.
pub const MCP_TOOLS: &[&str] = &[
    "status",
    "read_fields",
    "plan_change",
    "submit_approval",
    "apply_plan",
    "list_backups",
    "backup_now",
    "smdr_query",
];

pub const FORBIDDEN_MCP_TOOLS: &[&str] = &[
    "set_mode",
    "set_profile",
    "switch_mode",
    "switch_profile",
    "mode_set",
    "profile_set",
];

pub fn http_dispatch(method: HttpMethod, path: &str) -> HttpStatus {
    if FORBIDDEN_MODE_PROFILE_HTTP
        .iter()
        .any(|(p, m)| *p == path && *m == method)
    {
        return HttpStatus::NotFound;
    }
    if HTTP_ROUTES
        .iter()
        .any(|r| route_path_matches(r.path, path) && r.method == method)
    {
        return HttpStatus::Ok;
    }
    if HTTP_ROUTES.iter().any(|r| route_path_matches(r.path, path)) {
        return HttpStatus::MethodNotAllowed;
    }
    HttpStatus::NotFound
}

/// Whether `path` is a path of the route `pattern`: the same segments, where a segment of
/// the pattern written in braces stands for any one segment that is not empty.
pub fn route_path_matches(pattern: &str, path: &str) -> bool {
    let mut wanted = pattern.split('/');
    let mut given = path.split('/');
    loop {
        match (wanted.next(), given.next()) {
            (None, None) => return true,
            (Some(w), Some(g)) if w.starts_with('{') && w.ends_with('}') => {
                if g.is_empty() {
                    return false;
                }
            }
            (Some(w), Some(g)) if w == g => {}
            _ => return false,
        }
    }
}

pub fn mcp_invoke(tool: &str) -> HttpStatus {
    if FORBIDDEN_MCP_TOOLS.contains(&tool) {
        return HttpStatus::NotFound;
    }
    if MCP_TOOLS.contains(&tool) {
        return HttpStatus::Ok;
    }
    HttpStatus::NotFound
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_with_a_plan_id_matches_one_segment_in_its_place_and_nothing_else() {
        let route = "/plan/{plan_id}/apply";
        assert!(route_path_matches(
            route,
            "/plan/0123456789abcdef0123456789abcdef/apply"
        ));
        assert!(!route_path_matches(route, "/plan//apply"));
        assert!(!route_path_matches(route, "/plan/a/b/apply"));
        assert!(!route_path_matches(route, "/plan/a/apply/status"));
        assert!(!route_path_matches(route, "/plan/a"));
        assert!(route_path_matches("/plan", "/plan"));
        assert!(!route_path_matches("/plan", "/plan/"));
        assert_eq!(
            http_dispatch(HttpMethod::Delete, "/plan/abc/apply"),
            HttpStatus::MethodNotAllowed
        );
        assert_eq!(
            http_dispatch(HttpMethod::Post, "/plan/abc/apply"),
            HttpStatus::Ok
        );
        assert_eq!(
            http_dispatch(HttpMethod::Post, "/plan/abc/apply/status"),
            HttpStatus::MethodNotAllowed
        );
        for path in HTTP_APPROVAL_APPLY_PATHS {
            assert!(
                !HTTP_ROUTES.iter().any(|r| route_path_matches(r.path, path)),
                "{path}"
            );
        }
    }

    #[test]
    fn no_http_route_changes_mode_or_profile() {
        for (path, method) in FORBIDDEN_MODE_PROFILE_HTTP {
            assert_eq!(
                http_dispatch(*method, path),
                HttpStatus::NotFound,
                "{method:?} {path}"
            );
        }
        for route in HTTP_ROUTES {
            assert!(
                !path_switches_mode_or_profile(route.path),
                "registered route must not switch mode/profile: {}",
                route.path
            );
        }
    }

    #[test]
    fn forbidden_http_paths_return_404_or_405() {
        assert_eq!(
            http_dispatch(HttpMethod::Get, "/api/mode"),
            HttpStatus::NotFound
        );
        assert_eq!(http_dispatch(HttpMethod::Post, "/api/plan"), HttpStatus::Ok);
        assert_eq!(
            http_dispatch(HttpMethod::Get, "/api/plan"),
            HttpStatus::MethodNotAllowed
        );
    }

    #[test]
    fn approval_apply_http_paths_are_not_web_routes() {
        for path in HTTP_APPROVAL_APPLY_PATHS {
            assert_eq!(
                http_dispatch(HttpMethod::Post, path),
                HttpStatus::NotFound,
                "POST {path}"
            );
        }
    }

    #[test]
    fn no_mcp_tool_changes_mode_or_profile() {
        for tool in FORBIDDEN_MCP_TOOLS {
            assert_eq!(mcp_invoke(tool), HttpStatus::NotFound);
        }
        for tool in MCP_TOOLS {
            assert!(
                !FORBIDDEN_MCP_TOOLS.contains(tool),
                "allowed tool must not be forbidden: {tool}"
            );
        }
    }

    fn path_switches_mode_or_profile(path: &str) -> bool {
        path.contains("mode") || path.contains("profile")
    }
}
