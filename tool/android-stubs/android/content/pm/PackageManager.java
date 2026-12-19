package android.content.pm;
import android.content.Intent;
import java.util.List;
public abstract class PackageManager {
    public static final int PERMISSION_GRANTED = 0;
    public static class NameNotFoundException extends Exception {}
    public abstract List<ResolveInfo> queryIntentActivities(Intent intent, int flags);
}
