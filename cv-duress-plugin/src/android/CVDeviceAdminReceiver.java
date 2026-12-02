package app.ciphervault.duress;

import android.app.admin.DeviceAdminReceiver;

/** Required so the app can hold device-admin and call wipeData(). */
public class CVDeviceAdminReceiver extends DeviceAdminReceiver {
}
