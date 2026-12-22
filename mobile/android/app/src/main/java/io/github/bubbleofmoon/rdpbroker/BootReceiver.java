package io.github.bubbleofmoon.rdpbroker;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;

public final class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (!Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) return;
        if (!new Account(context).mayRecover() || VpnService.prepare(context) != null) return;
        try {
            BrokerVpn.request(context, BrokerVpn.RESUME);
        } catch (RuntimeException ignored) {
            /* policy may disallow background start */
        }
    }
}
