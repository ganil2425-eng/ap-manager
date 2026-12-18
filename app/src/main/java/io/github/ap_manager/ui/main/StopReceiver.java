package io.github.ap_manager.ui.main;

import io.github.ap_manager.feature.ftp.FtpForegroundService;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import io.github.ap_manager.feature.files.FtpController;

public class StopReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        Intent stopIntent = new Intent(context, FtpForegroundService.class);
        context.stopService(stopIntent);
        if(FtpController.ftpServer != null) {
            FtpController.ftpServer.stop();
            FtpController.ftpServer = null;
        }
        Intent uiIntent = new Intent("io.github.ap_manager.FTP_STOPPED");
        context.sendBroadcast(uiIntent);
    }
}
