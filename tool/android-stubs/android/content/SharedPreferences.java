package android.content;
import java.util.Map;
public interface SharedPreferences {
    Map<String, ?> getAll();
    String getString(String k, String d);
    int getInt(String k, int d);
    long getLong(String k, long d);
    Editor edit();
    interface Editor {
        Editor putString(String k, String v);
        Editor putInt(String k, int v);
        Editor putLong(String k, long v);
        Editor remove(String k);
        boolean commit();
    }
}
