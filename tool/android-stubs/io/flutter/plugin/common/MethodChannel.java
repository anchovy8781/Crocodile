package io.flutter.plugin.common;
public class MethodChannel {
    public interface Result { void success(Object o); void error(String code, String msg, Object details); void notImplemented(); }
    public interface MethodCallHandler { void onMethodCall(MethodCall call, Result result); }
    public MethodChannel(BinaryMessenger m, String name) {}
    public void setMethodCallHandler(MethodCallHandler h) {}
}
