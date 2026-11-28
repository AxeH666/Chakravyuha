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
        PhotoTiming.WatchState waiting = PhotoTiming.WatchState.WAITING;
        PhotoTiming.WatchState lost = PhotoTiming.watchState(waiting, 500, 600, false, false);
        require(lost == PhotoTiming.WatchState.LOST);
        require(PhotoTiming.watchState(lost, 520, 600, true, true) == lost);
        require(PhotoTiming.watchState(waiting, 600, 600, true, true) == lost);
        PhotoTiming.WatchState live = PhotoTiming.watchState(waiting, 550, 600, true, true);
        require(live == PhotoTiming.WatchState.LIVE);
        require(PhotoTiming.watchState(live, 590, 600, true, false) == lost);
    }
}
