package io.github.ap_manager.util.misc;

import android.app.Activity;
import android.os.Handler;
import android.os.Looper;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Shared application thread pools and lifecycle-safe main-thread UI dispatchers.
 */
public final class AppExecutors {

    private static final int CPU_COUNT = Math.max(2, Runtime.getRuntime().availableProcessors());
    // Cap active workers to avoid thermal throttling and battery drain on mid/low-end SoCs.
    private static final ExecutorService IO_EXECUTOR = createBoundedPool(
            "mp-io-", Math.min(8, Math.max(4, CPU_COUNT)), Thread.NORM_PRIORITY - 1);

    private static final ExecutorService CPU_EXECUTOR = createBoundedPool(
            "mp-cpu-", Math.min(4, CPU_COUNT), Thread.NORM_PRIORITY - 1);

    private static ExecutorService createBoundedPool(String prefix, int maxThreads, int priority) {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                maxThreads,
                maxThreads,
                30L,
                TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(),
                new NamedDaemonFactory(prefix, priority));
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());

    private AppExecutors() {
    }

    public static ExecutorService io() {
        return IO_EXECUTOR;
    }

    public static ExecutorService cpu() {
        return CPU_EXECUTOR;
    }

    public static Handler mainHandler() {
        return MAIN_HANDLER;
    }

    /**
     * Posts {@code action} to the main thread only if {@code activity} is still alive.
     */
    public static void runOnUiIfAlive(@Nullable Activity activity, @NonNull Runnable action) {
        if (!isActivityAlive(activity)) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            action.run();
            return;
        }
        MAIN_HANDLER.post(() -> {
            if (isActivityAlive(activity)) {
                action.run();
            }
        });
    }

    public static boolean isActivityAlive(@Nullable Activity activity) {
        return activity != null && !activity.isFinishing() && !activity.isDestroyed();
    }

    private static final class NamedDaemonFactory implements ThreadFactory {
        private final String prefix;
        private final int priority;
        private final AtomicInteger counter = new AtomicInteger(1);

        NamedDaemonFactory(String prefix, int priority) {
            this.prefix = prefix;
            this.priority = Math.max(Thread.MIN_PRIORITY, Math.min(Thread.MAX_PRIORITY, priority));
        }

        @Override
        public Thread newThread(@NonNull Runnable r) {
            Thread t = new Thread(r, prefix + counter.getAndIncrement());
            t.setDaemon(true);
            t.setPriority(priority);
            return t;
        }
    }
}
