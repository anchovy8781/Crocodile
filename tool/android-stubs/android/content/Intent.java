package android.content;
import android.net.Uri;
public class Intent {
    public static final int FLAG_ACTIVITY_SINGLE_TOP = 0x20000000;
    public static final int FLAG_ACTIVITY_NEW_TASK = 0x10000000;
    public static final String ACTION_MAIN = "android.intent.action.MAIN";
    public static final String ACTION_BOOT_COMPLETED = "android.intent.action.BOOT_COMPLETED";
    public static final String ACTION_MY_PACKAGE_REPLACED = "android.intent.action.MY_PACKAGE_REPLACED";
    public static final String ACTION_CREATE_DOCUMENT = "android.intent.action.CREATE_DOCUMENT";
    public static final String CATEGORY_LAUNCHER = "android.intent.category.LAUNCHER";
    public static final String CATEGORY_OPENABLE = "android.intent.category.OPENABLE";
    public static final String EXTRA_TITLE = "android.intent.extra.TITLE";
    public Intent(Context c, Class<?> cls) {}
    public Intent(String action) {}
    public Intent setAction(String a) { return this; }
    public String getAction() { return null; }
    public Intent addFlags(int f) { return this; }
    public Intent addCategory(String c) { return this; }
    public Intent setType(String t) { return this; }
    public Intent putExtra(String name, String value) { return this; }
    public Uri getData() { return null; }
}
