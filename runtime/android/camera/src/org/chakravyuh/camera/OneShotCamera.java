package org.chakravyuh.camera;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Size;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

final class OneShotCamera {
    private static final int IMAGE_LIMIT = 2 * 1024 * 1024;

    private OneShotCamera() {}

    static byte[] take(Context context, BooleanSupplier permitted) throws Exception {
        CameraManager manager = context.getSystemService(CameraManager.class);
        for (String id : manager.getCameraIdList()) {
            CameraCharacteristics info = manager.getCameraCharacteristics(id);
            if (!Integer.valueOf(CameraCharacteristics.LENS_FACING_BACK).equals(
                    info.get(CameraCharacteristics.LENS_FACING))) continue;
            StreamConfigurationMap map = info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map == null || map.getOutputSizes(ImageFormat.JPEG) == null) continue;
            Size size = Arrays.stream(map.getOutputSizes(ImageFormat.JPEG))
                    .filter(item -> item.getWidth() <= 1600 && item.getHeight() <= 1200)
                    .max(java.util.Comparator.comparingInt(item -> item.getWidth() * item.getHeight()))
                    .orElse(null);
            if (size != null) return take(manager, id, size, permitted);
        }
        throw new IOException("No bounded rear camera output");
    }

    private static byte[] take(CameraManager manager, String id, Size size, BooleanSupplier permitted)
            throws Exception {
        CompletableFuture<byte[]> image = new CompletableFuture<>();
        AtomicBoolean active = new AtomicBoolean(true);
        AtomicReference<CameraDevice> opened = new AtomicReference<>();
        BooleanSupplier stillAllowed = () -> active.get() && permitted.getAsBoolean();
        HandlerThread callbackThread = new HandlerThread("lab-camera");
        callbackThread.start();
        Handler handler = new Handler(callbackThread.getLooper());
        try (ImageReader reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.JPEG, 2)) {
            reader.setOnImageAvailableListener(source -> {
                try (Image frame = source.acquireNextImage()) {
                    if (frame == null || !stillAllowed.getAsBoolean()) return;
                    ByteBuffer bytes = frame.getPlanes()[0].getBuffer();
                    if (bytes.remaining() > IMAGE_LIMIT) throw new IOException("Camera image exceeds bound");
                    byte[] jpeg = new byte[bytes.remaining()];
                    bytes.get(jpeg);
                    image.complete(jpeg);
                } catch (Exception error) {
                    image.completeExceptionally(error);
                }
            }, handler);
            if (!stillAllowed.getAsBoolean()) throw new IOException("Photo session ended");
            manager.openCamera(id, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    opened.set(camera);
                    if (!stillAllowed.getAsBoolean()) {
                        camera.close();
                        return;
                    }
                    try {
                        camera.createCaptureSession(Collections.singletonList(reader.getSurface()),
                                new CameraCaptureSession.StateCallback() {
                                    @Override
                                    public void onConfigured(CameraCaptureSession capture) {
                                        if (!stillAllowed.getAsBoolean()) {
                                            capture.close();
                                            return;
                                        }
                                        try {
                                            CaptureRequest.Builder request =
                                                    camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
                                            request.addTarget(reader.getSurface());
                                            request.set(CaptureRequest.FLASH_MODE, CaptureRequest.FLASH_MODE_OFF);
                                            capture.capture(request.build(), null, handler);
                                        } catch (Exception error) {
                                            image.completeExceptionally(error);
                                        }
                                    }

                                    @Override
                                    public void onConfigureFailed(CameraCaptureSession capture) {
                                        image.completeExceptionally(new IOException("Camera setup failed"));
                                    }
                                }, handler);
                    } catch (Exception error) {
                        image.completeExceptionally(error);
                    }
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    camera.close();
                    image.completeExceptionally(new IOException("Camera disconnected"));
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    onDisconnected(camera);
                }
            }, handler);
            while (stillAllowed.getAsBoolean()) {
                try {
                    byte[] jpeg = image.get(75, TimeUnit.MILLISECONDS);
                    if (!stillAllowed.getAsBoolean()) throw new IOException("Photo session ended");
                    return withoutMetadata(jpeg);
                } catch (TimeoutException pending) {
                    // Recheck the foreground permission while waiting for the native callback.
                }
            }
            throw new IOException("Photo session ended");
        } finally {
            active.set(false);
            CameraDevice camera = opened.getAndSet(null);
            if (camera != null) camera.close();
            callbackThread.quitSafely();
        }
    }

    private static byte[] withoutMetadata(byte[] jpeg) throws IOException {
        Bitmap bitmap = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length);
        if (bitmap == null) throw new IOException("Invalid camera output");
        try {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            if (!bitmap.compress(Bitmap.CompressFormat.JPEG, 80, output) || output.size() > IMAGE_LIMIT) {
                throw new IOException("Clean image exceeds bound");
            }
            return output.toByteArray();
        } finally {
            bitmap.recycle();
        }
    }
}
