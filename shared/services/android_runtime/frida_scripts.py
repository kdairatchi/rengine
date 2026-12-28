"""Ticket 42b — built-in Frida script catalog.

Each script is a minimal, read-only instrumentation that reports back
through Frida's `send()` channel. The Celery task reads these sends,
converts them to AndroidFinding entries. Scripts are kept small on
purpose — one hook, one category, one line of evidence.

No destructive actions. Scripts hook, observe, report. They never
modify traffic, alter memory, or disable security features.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class FridaScript:
    name: str
    category: str
    description: str
    source: str


_CLEARTEXT_HTTP = FridaScript(
    name="cleartext_http",
    category="apk.runtime.cleartext_http",
    description="Reports any http:// URL the app opens.",
    source=r"""
Java.perform(function () {
    var URL = Java.use('java.net.URL');
    URL.$init.overload('java.lang.String').implementation = function (s) {
        try {
            if (s && s.toLowerCase().startsWith('http:')) {
                send({category: 'apk.runtime.cleartext_http',
                      severity: 'medium',
                      title: 'cleartext http',
                      evidence: {url: s}});
            }
        } catch (e) {}
        return this.$init(s);
    };
});
""".strip(),
)


_SENSITIVE_LOG = FridaScript(
    name="sensitive_log",
    category="apk.runtime.sensitive_log",
    description=(
        "Reports android.util.Log calls whose tag or message contains "
        "password / token / secret / jwt / cookie."
    ),
    source=r"""
Java.perform(function () {
    var Log = Java.use('android.util.Log');
    var pat = /password|token|secret|jwt|bearer|cookie/i;
    function hook(level) {
        Log[level].overload('java.lang.String', 'java.lang.String')
          .implementation = function (tag, msg) {
            try {
                if (pat.test(tag) || pat.test(msg)) {
                    send({category: 'apk.runtime.sensitive_log',
                          severity: 'low',
                          title: 'sensitive data in log',
                          evidence: {tag: tag, excerpt: msg.substring(0, 160)}});
                }
            } catch (e) {}
            return this[level].apply(this, arguments);
          };
    }
    ['d','i','w','e','v'].forEach(hook);
});
""".strip(),
)


_WEBVIEW_JS_ENABLED = FridaScript(
    name="webview_js_enabled",
    category="apk.runtime.webview_js",
    description=(
        "Reports when WebView.setJavaScriptEnabled(true) is called — a "
        "common source of XSS-to-native escalations in combination with "
        "addJavascriptInterface."
    ),
    source=r"""
Java.perform(function () {
    var WebSettings = Java.use('android.webkit.WebSettings');
    WebSettings.setJavaScriptEnabled.implementation = function (enabled) {
        if (enabled) {
            send({category: 'apk.runtime.webview_js',
                  severity: 'info',
                  title: 'WebView JS enabled',
                  evidence: {stack: 'see adb logcat for backtrace'}});
        }
        return this.setJavaScriptEnabled(enabled);
    };
});
""".strip(),
)


CATALOG: dict[str, FridaScript] = {
    s.name: s
    for s in (_CLEARTEXT_HTTP, _SENSITIVE_LOG, _WEBVIEW_JS_ENABLED)
}


def script_source(name: str) -> str:
    """Raw Frida JS for a named script. Unknown names return ''."""
    s = CATALOG.get(name)
    return s.source if s else ""


def resolve_scripts(names: list[str]) -> list[FridaScript]:
    """Resolve the ordered list of script names to script objects,
    silently skipping unknown names (the runtime adapter records the
    unknown names in its stderr so operators can spot typos)."""
    out: list[FridaScript] = []
    for n in names:
        s = CATALOG.get(n)
        if s is not None:
            out.append(s)
    return out
