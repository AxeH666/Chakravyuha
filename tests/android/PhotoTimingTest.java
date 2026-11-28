package org.chakravyuh.camera;

public final class PhotoTimingTest {
    private static void require(boolean condition) {
        if (!condition) throw new AssertionError("Android camera deadline test failed");
    }

    public static void main(String[] args) {
        require(PhotoTiming.claimDeadline(500, 530, 100, 1100) == 600);
        require(PhotoTiming.claimDeadline(500, 610, 100, 1100) < 0);
        require(PhotoTiming.claimDeadline(500, 530, 100, 10) == 540);
        require(PhotoTiming.claimDeadline(500, 530, 4001, 4000) < 0);
        require(PhotoTiming.pulseFresh(520, 610, 510));
        require(!PhotoTiming.pulseFresh(520, 610, Long.MIN_VALUE));
        require(!PhotoTiming.pulseFresh(900, 930, 590));
        require(!PhotoTiming.pulseFresh(930, 930, 920));
        require(!PhotoTiming.pulseFresh(900, 930, 920));
        PhotoTiming.PulseWindow firstLost = new PhotoTiming.PulseWindow(1500, 600);
        firstLost.close();
        require(!firstLost.observe(520, 1000));
        require(!firstLost.live(520));
        PhotoTiming.PulseWindow firstLate = new PhotoTiming.PulseWindow(1500, 600);
        require(!firstLate.observe(600, 920));
        PhotoTiming.PulseWindow active = new PhotoTiming.PulseWindow(1500, 600);
        require(active.observe(520, 1000));
        require(active.observe(620, 900));
        require(active.live(700));
        require(!active.observe(901, 600));
        require(!active.live(901));
        require(!active.observe(950, 555));
    }
}
