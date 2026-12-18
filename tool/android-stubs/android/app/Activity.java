package android.app;
import android.content.*;
public class Activity extends ContextWrapper {
    public static final int RESULT_OK = -1;
    public void startActivityForResult(Intent i, int code) {}
    public void requestPermissions(String[] p, int code) {}
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {}
}
