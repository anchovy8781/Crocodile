package android.net;
public class ConnectivityManager {
    public static class NetworkCallback {
        public void onLinkPropertiesChanged(Network n, LinkProperties lp) {}
        public void onLost(Network n) {}
    }
    public void registerNetworkCallback(NetworkRequest r, NetworkCallback cb) {}
    public void unregisterNetworkCallback(NetworkCallback cb) {}
}
