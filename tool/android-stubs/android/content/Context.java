package android.content;
import android.content.pm.PackageManager;
import java.io.File;
public class Context {
    public static final int MODE_PRIVATE = 0;
    public Context getApplicationContext() { return this; }
    public <T> T getSystemService(Class<T> c) { return null; }
    public SharedPreferences getSharedPreferences(String name, int mode) { return null; }
    public File getFilesDir() { return null; }
    public ComponentName startForegroundService(Intent i) { return null; }
    public int checkSelfPermission(String p) { return 0; }
    public String getPackageName() { return ""; }
    public PackageManager getPackageManager() { return null; }
    public ContentResolver getContentResolver() { return null; }
}
