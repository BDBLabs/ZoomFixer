import Foundation

/// The only operations ZoomFixer may run with administrator privileges.
///
/// Every privileged call goes through one fixed AppleScript and one fixed
/// shell helper (`PrivilegedHelper.helperScript`). Values such as file paths,
/// interface names and hosts-file lines are passed as separate arguments.
/// They are never spliced into AppleScript or shell source, so a crafted
/// value cannot turn into a command that runs as root.
enum AdminAction: Equatable {
    /// Remove these exact lines from /etc/hosts. The helper refuses any line
    /// that is not a 0.0.0.0 / 127.x entry for a zoom.us host.
    case removeHostsLines([String])
    /// Remove, re-add and unblock these app bundles in the Application Firewall.
    case allowInFirewall(apps: [String])
    /// Ask the interface to renew its DHCP lease.
    case renewDHCP(interface: String)
    /// Copy the package to a root-only folder, check it is signed by Zoom,
    /// remove old system-wide Zoom bundles, flush DNS, install the package,
    /// reset bundle ownership and re-allow Zoom in the firewall.
    case installZoom(package: String, removeApps: [String])

    var subcommand: String {
        switch self {
        case .removeHostsLines: return "hosts-remove-lines"
        case .allowInFirewall: return "firewall-allow"
        case .renewDHCP: return "dhcp-renew"
        case .installZoom: return "install-zoom"
        }
    }

    var arguments: [String] {
        switch self {
        case let .removeHostsLines(lines): return lines
        case let .allowInFirewall(apps): return apps
        case let .renewDHCP(interface): return [interface]
        case let .installZoom(package, removeApps): return [package] + removeApps
        }
    }

    /// Short, human-readable form for logs and error messages.
    var summary: String {
        ([subcommand] + arguments).joined(separator: " ")
    }
}

enum PrivilegedHelperError: LocalizedError, Equatable {
    case invalidArgument(String)

    var errorDescription: String? {
        switch self {
        case let .invalidArgument(detail):
            return "Refused to run admin command: \(detail)"
        }
    }
}

struct PrivilegedHelper {
    static let osascriptPath = "/usr/bin/osascript"

    /// Fixed AppleScript. It shell-quotes each argument it receives with
    /// `quoted form of` and runs the result as administrator. No request
    /// changes this source.
    static let appleScriptLines: [String] = [
        "on run argv",
        "set cmd to \"\"",
        "repeat with arg in argv",
        "set cmd to cmd & quoted form of (arg as text) & \" \"",
        "end repeat",
        "do shell script cmd with administrator privileges",
        "end run"
    ]

    /// `$0` the helper sees. Only used in its error messages.
    static let helperName = "zoomfixer-admin"

    /// Arguments for `/usr/bin/osascript`. Validates the request first.
    static func osascriptArguments(for action: AdminAction) throws -> [String] {
        try validate(action)
        let script = appleScriptLines.flatMap { ["-e", $0] }
        return script + ["/bin/bash", "-c", helperScript, helperName, action.subcommand] + action.arguments
    }

    // MARK: - Validation (the helper repeats these checks as root)

    static func validate(_ action: AdminAction) throws {
        for value in action.arguments where !isSafeArgument(value) {
            throw PrivilegedHelperError.invalidArgument("value contains a line break or NUL")
        }

        switch action {
        case let .removeHostsLines(lines):
            guard !lines.isEmpty else { throw PrivilegedHelperError.invalidArgument("no hosts lines given") }
            for line in lines where !isZoomBlockingHostsLine(line) {
                throw PrivilegedHelperError.invalidArgument("not a Zoom-blocking hosts entry: \(line)")
            }
        case let .allowInFirewall(apps):
            guard !apps.isEmpty else { throw PrivilegedHelperError.invalidArgument("no apps given") }
            for app in apps where !isApplicationsBundle(app) {
                throw PrivilegedHelperError.invalidArgument("not an app in /Applications: \(app)")
            }
        case let .renewDHCP(interface):
            guard isInterfaceName(interface) else {
                throw PrivilegedHelperError.invalidArgument("not an interface name: \(interface)")
            }
        case let .installZoom(package, removeApps):
            guard isPackagePath(package) else {
                throw PrivilegedHelperError.invalidArgument("not an absolute .pkg path: \(package)")
            }
            for app in removeApps where !isApplicationsBundle(app) {
                throw PrivilegedHelperError.invalidArgument("not an app in /Applications: \(app)")
            }
        }
    }

    static func isSafeArgument(_ value: String) -> Bool {
        !value.unicodeScalars.contains(where: { $0 == "\n" || $0 == "\r" || $0 == "\0" })
    }

    static func isInterfaceName(_ value: String) -> Bool {
        value.range(of: #"^[a-z]{1,15}[0-9]{1,4}$"#, options: .regularExpression) != nil
    }

    /// A Zoom app bundle (name starts with "zoom", any case) under /Applications.
    static func isApplicationsBundle(_ value: String) -> Bool {
        guard isSafeArgument(value), value.hasPrefix("/Applications/"), value.hasSuffix(".app") else { return false }
        let components = value.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
        guard !components.contains(".."), !components.contains("."), !components.contains("") else { return false }
        return components.last.map { $0.lowercased().hasPrefix("zoom") } ?? false
    }

    static func isPackagePath(_ value: String) -> Bool {
        guard isSafeArgument(value), value.hasPrefix("/"), value.hasSuffix(".pkg") else { return false }
        let components = value.split(separator: "/", omittingEmptySubsequences: false)
        return !components.contains("..")
    }

    /// The rule the preview, the repair step and the helper all share: an
    /// IPv4 sink address (0.0.0.0 or 127.x) followed by at least one host name
    /// that is zoom.us or ends in .zoom.us.
    static func isZoomBlockingHostsLine(_ value: String) -> Bool {
        guard isSafeArgument(value) else { return false }
        return value.range(
            of: #"^[ \t]*(0\.0\.0\.0|127\.[0-9.]+)[ \t]+([^#]*[ \t])?([A-Za-z0-9.-]*\.)?zoom\.us([ \t#]|$)"#,
            options: .regularExpression
        ) != nil
    }

    // MARK: - Helper program

    /// Fixed shell program, run as root as
    /// `bash -c helperScript zoomfixer-admin <subcommand> <args...>`.
    /// It treats its arguments only as data and re-validates every one.
    /// Written for the bash 3.2 that ships with macOS.
    static let helperScript = #"""
set -euo pipefail
umask 022
export PATH=/usr/bin:/bin:/usr/sbin:/sbin

FW=/usr/libexec/ApplicationFirewall/socketfilterfw
HOSTS=/etc/hosts
ZOOM_APPS=("/Applications/zoom.us.app" "/Applications/Zoom.app" "/Applications/Zoom Workplace.app")
# Zoom's Apple Developer ID. The installer package must be signed with it.
ZOOM_PKG_SIGNER='Developer ID Installer: Zoom Video Communications, Inc. (BJ4HAAB9B3)'
NL=$'\n'
CR=$'\r'
HOSTS_RE=$'^[ \t]*(0\\.0\\.0\\.0|127\\.[0-9.]+)[ \t]+([^#]*[ \t])?([A-Za-z0-9.-]*\\.)?zoom\\.us([ \t#]|$)'
IFACE_RE='^[a-z]{1,15}[0-9]{1,4}$'

die() { printf '%s: %s\n' "$0" "$*" >&2; exit 64; }

no_breaks() {
  case "$1" in *"$NL"*|*"$CR"*) return 1 ;; esac
  return 0
}

# A Zoom app bundle somewhere under /Applications (the name starts with
# "zoom", any case, like the app's own `find -iname "zoom*.app"`).
is_app_bundle() {
  no_breaks "$1" || return 1
  case "$1" in /Applications/*.app) ;; *) return 1 ;; esac
  case "$1/" in */../*|*/./*|*//*) return 1 ;; esac
  case "${1##*/}" in [Zz][Oo][Oo][Mm]*.app) ;; *) return 1 ;; esac
  return 0
}

is_zoom_block_line() {
  no_breaks "$1" || return 1
  [[ "$1" =~ $HOSTS_RE ]]
}

allow_in_firewall() {
  if [ ! -x "$FW" ]; then return 0; fi
  "$FW" --remove "$1" >/dev/null 2>&1 || true
  "$FW" --add "$1"
  "$FW" --unblockapp "$1" || true
}

[ "$#" -ge 1 ] || die "missing subcommand"
sub=$1
shift

case "$sub" in
  hosts-remove-lines)
    [ "$#" -ge 1 ] || die "no lines given"
    for line in "$@"; do
      is_zoom_block_line "$line" || die "refusing a hosts line that is not a Zoom block entry"
    done
    staged=$(mktemp "$HOSTS.zoomfixer.XXXXXX")
    trap 'rm -f "$staged"' EXIT
    status=0
    # Match each line with and without a trailing CR, for CRLF hosts files.
    grep -vxF -f <(for line in "$@"; do printf '%s\n%s\r\n' "$line" "$line"; done) "$HOSTS" > "$staged" || status=$?
    [ "$status" -le 1 ] || die "could not read $HOSTS"
    cp -p "$HOSTS" "$HOSTS.zoomfixer.bak"
    cat "$staged" > "$HOSTS"
    ;;

  firewall-allow)
    [ "$#" -ge 1 ] || die "no apps given"
    for app in "$@"; do
      is_app_bundle "$app" || die "refusing an app path outside /Applications"
    done
    for app in "$@"; do
      if [ -d "$app" ]; then allow_in_firewall "$app"; fi
    done
    ;;

  dhcp-renew)
    [ "$#" -eq 1 ] || die "expected one interface"
    [[ "$1" =~ $IFACE_RE ]] || die "refusing an interface name"
    ipconfig set "$1" DHCP
    ;;

  install-zoom)
    [ "$#" -ge 1 ] || die "missing package"
    pkg=$1
    shift
    no_breaks "$pkg" || die "refusing package path"
    case "$pkg" in /*.pkg) ;; *) die "refusing package path" ;; esac
    case "$pkg/" in */../*) die "refusing package path" ;; esac
    [ -f "$pkg" ] || die "package not found"
    if [ "$#" -gt 0 ]; then
      for app in "$@"; do
        is_app_bundle "$app" || die "refusing a non-Zoom app path or a path outside /Applications"
      done
    fi
    # The download sits in a folder the user can write to. Copy it somewhere
    # only root can write, then check Zoom's signature on that copy, so the
    # package that is installed is the one that was checked.
    stage=$(mktemp -d /private/var/root/zoomfixer-install.XXXXXX)
    trap 'rm -rf "$stage"' EXIT
    chmod 700 "$stage"
    cp "$pkg" "$stage/Zoom.pkg"
    signature=$(pkgutil --check-signature "$stage/Zoom.pkg") || die "installer package is not signed"
    case "$signature" in
      *"$ZOOM_PKG_SIGNER"*) ;;
      *) die "installer package is not signed by Zoom" ;;
    esac
    if [ "$#" -gt 0 ]; then
      for app in "$@"; do
        rm -rf -- "$app"
      done
    fi
    dscacheutil -flushcache || true
    killall -HUP mDNSResponder || true
    installer -pkg "$stage/Zoom.pkg" -target /
    for app in "${ZOOM_APPS[@]}"; do
      if [ -d "$app" ]; then
        chown -R root:wheel "$app"
        chmod -R 755 "$app"
        allow_in_firewall "$app" || true
      fi
    done
    ;;

  *)
    die "unknown subcommand"
    ;;
esac
"""#
}
