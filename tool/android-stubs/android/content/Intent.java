package android.content;
public class Intent {
    public static final int FLAG_ACTIVITY_SINGLE_TOP = 0x20000000;
    public static final int FLAG_ACTIVITY_NEW_TASK = 0x10000000;
    public Intent(Context c, Class<?> cls) {}
    public Intent setAction(String a) { return this; }
    public String getAction() { return null; }
    public Intent addFlags(int f) { return this; }
}
