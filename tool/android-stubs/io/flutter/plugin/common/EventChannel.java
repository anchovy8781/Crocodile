package io.flutter.plugin.common;
public class EventChannel {
    public interface EventSink { void success(Object o); void error(String c, String m, Object d); void endOfStream(); }
    public interface StreamHandler { void onListen(Object arguments, EventSink events); void onCancel(Object arguments); }
    public EventChannel(BinaryMessenger m, String name) {}
    public void setStreamHandler(StreamHandler h) {}
}
