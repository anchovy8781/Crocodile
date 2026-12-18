package io.flutter.embedding.android;
import android.app.Activity;
import android.content.Intent;
import io.flutter.embedding.engine.FlutterEngine;
public class FlutterActivity extends Activity {
    public void configureFlutterEngine(FlutterEngine e) {}
    public void cleanUpFlutterEngine(FlutterEngine e) {}
    @Override public void onActivityResult(int requestCode, int resultCode, Intent data) {}
}
