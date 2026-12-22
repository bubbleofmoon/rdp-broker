package io.github.bubbleofmoon.rdpbroker;

import android.app.PendingIntent;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.provider.Settings;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

public final class VpnTile extends TileService {
    @Override
    public void onStartListening() {
        Tile tile = getQsTile();
        if (tile == null) return;
        tile.setLabel("RDP Broker");
        BrokerVpn.State state = BrokerVpn.status;
        tile.setSubtitle(new Account(this).displayLabel(state));
        tile.setState(
                state.busy && state != BrokerVpn.State.STOPPING
                        ? Tile.STATE_ACTIVE
                        : Tile.STATE_INACTIVE);
        tile.updateTile();
    }

    @Override
    public void onClick() {
        if (isLocked()) {
            unlockAndRun(this::toggle);
            return;
        }
        toggle();
    }

    private void toggle() {
        if (BrokerVpn.status == BrokerVpn.State.STOPPING) return;
        if (BrokerVpn.managed) {
            open(new Intent(Settings.ACTION_VPN_SETTINGS));
            return;
        }
        if (!new Account(this).hasLink() || VpnService.prepare(this) != null) {
            open(new Intent(this, MainActivity.class));
            return;
        }
        try {
            BrokerVpn.request(this, BrokerVpn.status.busy ? BrokerVpn.STOP : BrokerVpn.START);
        } catch (RuntimeException unavailable) {
            open(new Intent(this, MainActivity.class));
        }
    }

    // The PendingIntent overload was added in API 34. Use the legacy
    // collapse call only on versions that lack the new platform method.
    @android.annotation.SuppressLint("StartActivityAndCollapseDeprecated")
    @SuppressWarnings("deprecation")
    private void open(Intent intent) {
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(
                    PendingIntent.getActivity(
                            this,
                            2,
                            intent,
                            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        } else {
            startActivityAndCollapse(intent);
        }
    }
}
