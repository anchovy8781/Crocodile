package android.net;
import android.app.Service;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.Context;
import android.os.ParcelFileDescriptor;
import java.net.Socket;
import java.net.DatagramSocket;
public class VpnService extends Service {
    public static final String SERVICE_INTERFACE = "android.net.VpnService";
    public static Intent prepare(Context c) { return null; }
    public boolean protect(Socket s) { return true; }
    public boolean protect(DatagramSocket s) { return true; }
    public void onRevoke() {}
    public class Builder {
        public Builder() {}
        public Builder setSession(String s) { return this; }
        public Builder setMtu(int m) { return this; }
        public Builder setBlocking(boolean b) { return this; }
        public Builder addAddress(String a, int p) { return this; }
        public Builder addDnsServer(String a) { return this; }
        public Builder addRoute(String a, int p) { return this; }
        public Builder setConfigureIntent(PendingIntent i) { return this; }
        public Builder setMetered(boolean m) { return this; }
        public Builder addAllowedApplication(String p) throws android.content.pm.PackageManager.NameNotFoundException { return this; }
        public Builder addDisallowedApplication(String p) throws android.content.pm.PackageManager.NameNotFoundException { return this; }
        public ParcelFileDescriptor establish() { return null; }
    }
}
