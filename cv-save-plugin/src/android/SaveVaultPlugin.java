package com.cipher.vault;

import org.apache.cordova.*;
import org.json.*;
import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.util.Base64;
import java.io.OutputStream;

public class SaveVaultPlugin extends CordovaPlugin {
    private static final int CREATE_DOC = 9001;
    private CallbackContext pending;
    private String pendingName;
    private byte[] pendingBytes;

    @Override
    public boolean execute(String action, JSONArray args, CallbackContext cb) throws JSONException {
        if (!"save".equals(action)) return false;
        String name = args.optString(0, "file.bin");
        String mime = args.optString(1, "application/octet-stream");
        String b64 = args.optString(2, "");
        if (b64.isEmpty()) { cb.error("empty payload"); return true; }
        byte[] data;
        try { data = Base64.decode(b64, Base64.DEFAULT); }
        catch (Exception e) { cb.error("bad base64: " + e.getMessage()); return true; }
        pendingBytes = data; pendingName = name; pending = cb;
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(mime);
        i.putExtra(Intent.EXTRA_TITLE, name);
        cordova.startActivityForResult(this, i, CREATE_DOC);
        return true;
    }

    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != CREATE_DOC) return;
        if (pending == null) return;
        if (resultCode != Activity.RESULT_OK || data == null || data.getData() == null) {
            pending.error("cancelled"); pending = null; pendingBytes = null; return;
        }
        Uri uri = data.getData();
        try {
            OutputStream os = cordova.getContext().getContentResolver().openOutputStream(uri, "w");
            os.write(pendingBytes); os.flush(); os.close();
            pending.success(uri.toString()); // user can grant persistent access later if needed
        } catch (Exception e) {
            pending.error("write failed: " + e.getMessage());
        }
        pending = null; pendingBytes = null; pendingName = null;
    }
}
