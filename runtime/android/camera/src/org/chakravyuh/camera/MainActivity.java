package org.chakravyuh.camera;

import android.app.Activity;
import android.app.KeyguardManager;
import android.Manifest;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.os.Bundle;
import android.os.SystemClock;
import android.os.UserManager;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final List<Button> buttons = new ArrayList<>();
    private TextView status;
    private LabClient client;
    private boolean supported;
    private volatile boolean foreground;
    private final AtomicBoolean armed = new AtomicBoolean();
    private Button stop;

    @Override
    public void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        UserManager users = getSystemService(UserManager.class);
        supported = users != null && users.isManagedProfile();

        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setPadding(24, 24, 24, 24);
        content.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(content);
        setContentView(scroll);

        EditText host = input(content, "Lab HTTPS address");
        EditText pin = input(content, "Lab certificate SHA-256");
        EditText commandPin = input(content, "Photo signing key SHA-256");
        status = new TextView(this);
        status.setTextIsSelectable(true);
        status.setText(supported ? "Awaiting lab connection" : "Open the app in the approved work profile");
        content.addView(status);
        button(content, "Prepare enrollment", view -> {
            String origin = host.getText().toString().trim();
            String fingerprint = pin.getText().toString().trim();
            submit(() -> {
                if (client != null) client.clear();
                client = new LabClient(origin, fingerprint);
                return client.prepare().toString(2);
            });
        });
        button(content, "Finish enrollment", view -> submit(() -> {
            requireClient().admit();
            return "Test app enrolled";
        }));
        button(content, "Upload synthetic marker", view -> submit(() ->
            "Upload SHA-256\n" + requireClient().upload(syntheticImage())));
        button(content, "Try the other lab collection", view -> submit(() ->
            "Upload refused. Check the lab readback for request\n"
                    + requireClient().verifyOtherCollectionDenied(syntheticImage())));
        button(content, "Clear this app's lab key", view -> submit(() -> {
            if (client == null) {
                LabClient.clearLabKeys();
            } else {
                client.clear();
            }
            client = null;
            return "Lab key cleared";
        }));
        button(content, "Enable 2-minute photo test", view -> {
            if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.CAMERA}, 1);
                status.setText("Grant camera permission, then enable the test");
                return;
            }
            String fingerprint = commandPin.getText().toString().trim();
            armed.set(true);
            stop.setEnabled(true);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            submit(() -> runPhotoSession(fingerprint));
        });
        stop = new Button(this);
        stop.setText("Stop photo test");
        stop.setEnabled(false);
        stop.setOnClickListener(view -> {
            armed.set(false);
            stop.setEnabled(false);
            status.setText("Stopping photo test");
        });
        content.addView(stop);
    }

    private EditText input(LinearLayout root, String hint) {
        EditText field = new EditText(this);
        field.setSingleLine(true);
        field.setHint(hint);
        root.addView(field);
        return field;
    }

    private void button(LinearLayout root, String label, View.OnClickListener onClick) {
        Button button = new Button(this);
        button.setText(label);
        button.setEnabled(supported);
        button.setOnClickListener(onClick);
        buttons.add(button);
        root.addView(button);
    }

    private LabClient requireClient() {
        if (client == null) throw new IllegalStateException("Prepare enrollment first");
        return client;
    }

    private void submit(Task task) {
        buttons.forEach(button -> button.setEnabled(false));
        status.setText("Working");
        worker.execute(() -> {
            String outcome;
            try {
                outcome = task.run();
            } catch (Exception error) {
                outcome = "Lab request unavailable or refused (" + error.getClass().getSimpleName() + ")";
            }
            String message = outcome;
            runOnUiThread(() -> {
                if (isDestroyed()) return;
                status.setText(message);
                stop.setEnabled(false);
                getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                buttons.forEach(button -> button.setEnabled(supported));
            });
        });
    }

    private byte[] syntheticImage() {
        Bitmap bitmap = Bitmap.createBitmap(32, 32, Bitmap.Config.ARGB_8888);
        bitmap.eraseColor(Color.rgb(15, 100, 130));
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            if (!bitmap.compress(Bitmap.CompressFormat.JPEG, 85, output)) {
                throw new IllegalStateException("Synthetic marker generation failed");
            }
            return output.toByteArray();
        } finally {
            bitmap.recycle();
        }
    }

    private boolean sessionUsable() {
        KeyguardManager lock = getSystemService(KeyguardManager.class);
        return armed.get() && foreground && lock != null && !lock.isDeviceLocked()
                && checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
    }

    private String runPhotoSession(String fingerprint) throws Exception {
        LabClient active = requireClient();
        String session = null;
        long ends = SystemClock.elapsedRealtime() + 120_000;
        try {
            if (!sessionUsable()) throw new IllegalStateException("Opted-in foreground session required");
            session = active.armPhoto(fingerprint);
            showPhotoStatus("Photo test session\n" + session);
            while (sessionUsable() && SystemClock.elapsedRealtime() < ends) {
                JSONObject command = active.pollPhoto(session);
                if (command == null) {
                    Thread.sleep(350);
                    continue;
                }
                if (!sessionUsable()) break;
                long deadline;
                try {
                    deadline = active.claimPhoto(session, command);
                } catch (LabClient.PhotoClaimRefused refused) {
                    continue;
                }
                long allowedThrough = Math.min(deadline, ends);
                if (!sessionUsable() || SystemClock.elapsedRealtime() >= allowedThrough) break;
                byte[] image;
                long readyBy = Math.min(allowedThrough, SystemClock.elapsedRealtime() + 300);
                try (LabClient.LivePhotoWatch online = active.watchPhoto(session, command, allowedThrough)) {
                    PhotoTiming.WatchState state = PhotoTiming.WatchState.WAITING;
                    while (sessionUsable() && state == PhotoTiming.WatchState.WAITING) {
                        state = PhotoTiming.watchState(state, SystemClock.elapsedRealtime(), readyBy,
                                online.pending(), online.active());
                        if (state == PhotoTiming.WatchState.WAITING) Thread.sleep(20);
                    }
                    if (!sessionUsable() || state != PhotoTiming.WatchState.LIVE) {
                        armed.set(false);
                        break;
                    }
                    image = OneShotCamera.take(this, () -> sessionUsable() && online.active());
                    if (!online.active()) {
                        armed.set(false);
                        break;
                    }
                }
                if (!sessionUsable() || SystemClock.elapsedRealtime() >= allowedThrough) break;
                String hash = active.uploadPhoto(command, image);
                showPhotoStatus("Photo test session\n" + session + "\nStored test photo\n" + hash);
            }
            return "Photo test ended. Camera closed.";
        } finally {
            armed.set(false);
            if (session != null) active.closePhoto(session);
        }
    }

    private void showPhotoStatus(String message) {
        runOnUiThread(() -> {
            if (foreground && armed.get()) status.setText(message);
        });
    }

    @Override
    protected void onResume() {
        super.onResume();
        foreground = true;
    }

    @Override
    protected void onPause() {
        foreground = false;
        armed.set(false);
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private interface Task {
        String run() throws Exception;
    }
}
