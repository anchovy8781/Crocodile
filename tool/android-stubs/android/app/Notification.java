package android.app;
import android.content.Context;
import android.graphics.drawable.Icon;
public class Notification {
    public static final String CATEGORY_SERVICE = "service";
    public static class Action {
        public static class Builder {
            public Builder(Icon i, CharSequence t, PendingIntent p) {}
            public Action build() { return null; }
        }
    }
    public static abstract class Style {}
    public static class BigTextStyle extends Style { public BigTextStyle bigText(CharSequence t) { return this; } }
    public static class Builder {
        public Builder(Context c, String channelId) {}
        public Builder setSmallIcon(int id) { return this; }
        public Builder setContentTitle(CharSequence t) { return this; }
        public Builder setContentText(CharSequence t) { return this; }
        public Builder setOngoing(boolean b) { return this; }
        public Builder setOnlyAlertOnce(boolean b) { return this; }
        public Builder setShowWhen(boolean b) { return this; }
        public Builder setCategory(String c) { return this; }
        public Builder setContentIntent(PendingIntent p) { return this; }
        public Builder addAction(Action a) { return this; }
        public Builder setStyle(Style s) { return this; }
        public Builder setAutoCancel(boolean b) { return this; }
        public Notification build() { return null; }
    }
}
