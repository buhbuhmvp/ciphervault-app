package app.ciphervault.duress;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.Environment;

import org.apache.cordova.CallbackContext;
import org.apache.cordova.CordovaPlugin;

import org.json.JSONArray;
import org.json.JSONException;

import java.io.File;

/**
 * CVWipe — duress destruction bridge.
 *
 * Honest about platform limits:
 *  - wipeData() needs device-admin and performs a full factory reset. It is the
 *    only supported way for an app to reset a device.
 *  - Shared/external storage deletion is restricted since Android 11. With
 *    MANAGE_EXTERNAL_STORAGE granted we can remove files in shared storage, but
 *    the OS still protects other apps' private dirs, and a removable SD card may
 *    be mounted read-only or be unmountable. Anything refused is reported.
 */
public class DuressWipePlugin extends CordovaPlugin {

    private DevicePolicyManager dpm() {
        return (DevicePolicyManager) cordova.getActivity()
                .getSystemService(Context.DEVICE_POLICY_SERVICE);
    }

    private ComponentName admin() {
        return new ComponentName(cordova.getActivity(), CVDeviceAdminReceiver.class);
    }

    @Override
    public boolean execute(String action, JSONArray args, CallbackContext cb) throws JSONException {
        switch (action) {
            case "isAvailable":
                cb.success("Android " + Build.VERSION.RELEASE);
                return true;
            case "isAdminActive":
                cb.success(dpm() != null && dpm().isAdminActive(admin()) ? "active" : "inactive");
                return true;
            case "requestAdmin":
                requestAdmin(cb);
                return true;
            case "deleteSd":
                cb.success(deleteExternal());
                return true;
            case "wipeDevice":
                cb.success(wipe());
                return true;
            default:
                return false;
        }
    }

    private void requestAdmin(final CallbackContext cb) {
        try {
            DevicePolicyManager d = dpm();
            if (d != null && d.isAdminActive(admin())) { cb.success("active"); return; }
            Intent i = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            i.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, admin());
            i.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Required only if you enable duress factory-reset in CipherVault.");
            final Activity act = cordova.getActivity();
            act.startActivity(i);
            cb.success("prompt-shown");
        } catch (Exception e) {
            cb.error("could not open device-admin prompt: " + e.getMessage());
        }
    }

    /** Best-effort recursive delete of shared external storage contents. */
    private String deleteExternal() {
        File root = Environment.getExternalStorageDirectory();
        if (root == null || !root.exists()) return "no external storage reported";
        if (!root.canWrite()) return "external storage is not writable (grant All files access)";

        int[] c = new int[3];   // [0]=files, [1]=folders, [2]=failures
        clearChildren(root, c);

        return "deleted " + c[0] + " file(s), " + c[1] + " folder(s)"
                + (c[2] > 0 ? "; " + c[2] + " item(s) could not be removed (Android protected them)" : "");
    }

    private void clearChildren(File dir, int[] c) {
        File[] kids = dir.listFiles();
        if (kids == null) return;
        for (File f : kids) {
            try {
                if (f.isDirectory()) {
                    clearChildren(f, c);
                    if (f.delete()) c[1]++; else c[2]++;
                } else {
                    if (f.delete()) c[0]++; else c[2]++;
                }
            } catch (Exception e) {
                c[2]++;
            }
        }
    }

    /** Factory reset. Destroys the device's user data. Irreversible. */
    private String wipe() {
        try {
            DevicePolicyManager d = dpm();
            if (d == null) return "device policy service unavailable";
            if (!d.isAdminActive(admin())) return "device admin is not active — enable it first";
            int flags = 0; // wipe everything, including the SD-card data the OS manages
            d.wipeData(flags);
            return "factory reset initiated";
        } catch (Exception e) {
            return "factory reset refused: " + e.getMessage();
        }
    }
}
