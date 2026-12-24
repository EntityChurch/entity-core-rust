//! **The environment a program this process starts on the host gets** — this process's own, less
//! what an AppImage bundle put in it.
//!
//! An AppImage runtime starts its program with `APPDIR` set and the bundle in front of the host's
//! search paths: `LD_LIBRARY_PATH`, `PATH`, `XDG_DATA_DIRS`, `GIO_MODULE_DIR` and the like. The
//! bundled program needs that (WebKit's helpers find their libraries through it, so the process
//! cannot clear it for itself). A HOST program it starts does not, and dies loading it: podman
//! under a bundle's older `libseccomp` exits 127 on `undefined symbol: seccomp_export_bpf_mem`, and
//! `kde-open` on `g_once_init_leave_pointer` (browser-rust `CR-17b-1`, measured on Fedora 43). So
//! the fix belongs where each host program is started, and every starter takes it from here.
//!
//! **Outside an AppImage (no `APPDIR`) nothing changes**: the environment is this process's own,
//! every variable as it is.

use std::ffi::{OsStr, OsString};

/// What the AppImage runtime sets that names no host path, removed whole.
const BUNDLE_ONLY: [&str; 6] = [
    "APPDIR",
    "APPIMAGE",
    "ARGV0",
    "OWD",
    "GTK_THEME",
    "GDK_BACKEND",
];

/// This process's environment as a host program should get it: [`host_environment_from`] over
/// [`std::env::vars_os`].
pub fn host_environment() -> Vec<(OsString, OsString)> {
    host_environment_from(std::env::vars_os())
}

/// `vars` as a host program should get them. When `APPDIR` is among them: the variables in
/// [`BUNDLE_ONLY`] are removed; from every other variable, the `:`-separated entries that are
/// `APPDIR` or under it are dropped, the rest kept in order, and a variable left with no entry is
/// removed. A variable with no entry under `APPDIR` keeps its bytes exactly (`DISPLAY=:0` is not
/// rewritten). With no `APPDIR`, `vars` unchanged.
pub fn host_environment_from(
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Vec<(OsString, OsString)> {
    let vars: Vec<(OsString, OsString)> = vars.into_iter().collect();
    let Some(appdir) = vars
        .iter()
        .find(|(k, _)| k == "APPDIR")
        .and_then(|(_, v)| v.to_str())
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty())
    else {
        return vars;
    };
    let under = |entry: &str| entry == appdir || entry.starts_with(&format!("{appdir}/"));
    vars.into_iter()
        .filter(|(k, _)| !BUNDLE_ONLY.iter().any(|b| k == OsStr::new(b)))
        .filter_map(|(k, v)| {
            let Some(text) = v.to_str() else {
                return Some((k, v));
            };
            let entries: Vec<&str> = text.split(':').collect();
            if !entries.iter().any(|e| under(e)) {
                return Some((k, v));
            }
            let kept: Vec<&str> = entries.into_iter().filter(|e| !under(e)).collect();
            if kept.iter().all(|e| e.is_empty()) {
                return None;
            }
            Some((k, OsString::from(kept.join(":"))))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn get<'a>(env: &'a [(OsString, OsString)], k: &str) -> Option<&'a str> {
        env.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.to_str().unwrap())
    }

    /// The shape measured on the AppImage's own process (browser-rust `CR-17b-1`).
    #[test]
    fn under_an_appimage_the_bundle_leaves_and_the_host_stays() {
        let a = "/tmp/.mount_EntityB1a2b3";
        let env = host_environment_from(vars(&[
            ("APPDIR", a),
            ("APPIMAGE", "/home/u/Apps/entity-browser.AppImage"),
            ("ARGV0", "entity-browser.AppImage"),
            ("OWD", "/home/u"),
            ("GDK_BACKEND", "x11"),
            (
                "LD_LIBRARY_PATH",
                &format!("{a}/usr/lib:{a}/usr/lib/x86_64-linux-gnu"),
            ),
            ("PATH", &format!("{a}/usr/bin:/usr/local/bin:/usr/bin")),
            (
                "XDG_DATA_DIRS",
                &format!("{a}/usr/share:/usr/local/share:/usr/share"),
            ),
            ("GIO_MODULE_DIR", &format!("{a}/usr/lib/gio/modules")),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("DISPLAY", ":0"),
            ("HOME", "/home/u"),
        ]));
        for gone in [
            "APPDIR",
            "APPIMAGE",
            "ARGV0",
            "OWD",
            "GDK_BACKEND",
            "LD_LIBRARY_PATH",
            "GIO_MODULE_DIR",
        ] {
            assert_eq!(get(&env, gone), None, "{gone}");
        }
        assert_eq!(get(&env, "PATH"), Some("/usr/local/bin:/usr/bin"));
        assert_eq!(
            get(&env, "XDG_DATA_DIRS"),
            Some("/usr/local/share:/usr/share")
        );
        assert_eq!(get(&env, "XDG_RUNTIME_DIR"), Some("/run/user/1000"));
        assert_eq!(
            get(&env, "DBUS_SESSION_BUS_ADDRESS"),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(get(&env, "DISPLAY"), Some(":0"));
        assert_eq!(get(&env, "HOME"), Some("/home/u"));
    }

    #[test]
    fn outside_an_appimage_nothing_changes() {
        let given = vars(&[
            ("LD_LIBRARY_PATH", "/opt/x/lib"),
            ("PATH", "/usr/bin"),
            ("GTK_THEME", "Adwaita"),
        ]);
        assert_eq!(host_environment_from(given.clone()), given);
    }

    /// A sibling directory whose name only begins with `APPDIR`'s is not under it.
    #[test]
    fn a_prefix_of_the_name_is_not_under_it() {
        let env = host_environment_from(vars(&[
            ("APPDIR", "/tmp/.mount_x/"),
            ("PATH", "/tmp/.mount_x/usr/bin:/tmp/.mount_xy/bin"),
        ]));
        assert_eq!(get(&env, "PATH"), Some("/tmp/.mount_xy/bin"));
    }
}
