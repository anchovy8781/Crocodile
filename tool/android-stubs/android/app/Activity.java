package android.app;
import android.content.*;
public class Activity extends ContextWrapper {
    public static final int RESULT_OK = -1;
    public void startActivityForResult(Intent i, int code) {}
    public void startActivity(Intent i) {}
    public void requestPermissions(String[] p, int code) {}
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {}
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {}
}
