package io.flutter.plugin.common;
public final class MethodCall {
    public final String method;
    public final Object arguments;
    public MethodCall(String m, Object a) { method = m; arguments = a; }
    public <T> T argument(String key) { return null; }
}
