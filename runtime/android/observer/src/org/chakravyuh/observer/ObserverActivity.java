package org.chakravyuh.observer;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.UserManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.security.MessageDigest;
import java.util.Locale;

public final class ObserverActivity extends Activity {
    private static final String CAMERA = "org.chakravyuh.camera";

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        LinearLayout display = new LinearLayout(this);
        display.setPadding(24, 24, 24, 24);
        display.setOrientation(LinearLayout.VERTICAL);
        setContentView(display);
        TextView state = new TextView(this);
        state.setTextIsSelectable(true);
        state.setText("Awaiting the work-profile readback.");
        display.addView(state);
        Button readback = new Button(this);
        readback.setText("Read installed camera state");
        readback.setOnClickListener(view -> {
            try {
                if (!managed()) throw new IllegalStateException("Managed profile required");
                PackageManager packages = getPackageManager();
                android.content.pm.Signature[] signers = packages
                        .getPackageInfo(CAMERA, PackageManager.GET_SIGNING_CERTIFICATES)
                        .signingInfo.getApkContentsSigners();
                if (signers.length != 1) throw new IllegalStateException("One exact camera signer required");
                StringBuilder fingerprint = new StringBuilder();
                for (byte item : MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())) {
                    fingerprint.append(String.format(Locale.ROOT, "%02x", item & 255));
                }
                state.setText("Readback app running in work profile\n"
                        + "Camera package: " + CAMERA + "\nSigner SHA-256: " + fingerprint + "\nSuspended: "
                        + packages.isPackageSuspended(CAMERA));
            } catch (Exception error) {
                state.setText("Android package state unavailable");
            }
        });
        display.addView(readback);
        Button launch = new Button(this);
        launch.setText("Try a fresh camera launch");
        launch.setOnClickListener(view -> {
            if (!managed()) return;
            Intent camera = getPackageManager().getLaunchIntentForPackage(CAMERA);
            if (camera == null) {
                state.setText("Camera launch unavailable");
                return;
            }
            try {
                startActivity(camera);
            } catch (RuntimeException error) {
                state.setText("Camera launch did not return a usable result");
            }
        });
        display.addView(launch);
    }

    private boolean managed() {
        UserManager users = getSystemService(UserManager.class);
        return users != null && users.isManagedProfile();
    }
}
