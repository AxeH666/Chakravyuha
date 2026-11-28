package org.chakravyuh.camera;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.os.Bundle;
import android.os.UserManager;
import android.view.View;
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

public final class MainActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final List<Button> buttons = new ArrayList<>();
    private TextView status;
    private LabClient client;
    private boolean supported;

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

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private interface Task {
        String run() throws Exception;
    }
}
