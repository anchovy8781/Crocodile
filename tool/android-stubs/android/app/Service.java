package android.app;
import android.content.*;
public class Service extends ContextWrapper {
    public static final int START_NOT_STICKY = 2;
    public static final int STOP_FOREGROUND_REMOVE = 1;
    public void onCreate() {}
    public int onStartCommand(Intent i, int flags, int startId) { return 0; }
    public void onDestroy() {}
    public final void startForeground(int id, Notification n) {}
    public final void startForeground(int id, Notification n, int type) {}
    public final void stopForeground(int flags) {}
    public final void stopSelf(int startId) {}
    public final void stopSelf() {}
}
