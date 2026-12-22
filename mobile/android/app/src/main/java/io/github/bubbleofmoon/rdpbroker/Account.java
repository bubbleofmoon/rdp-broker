package io.github.bubbleofmoon.rdpbroker;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import io.rdpbroker.bridge.Bridge;
import io.rdpbroker.bridge.Rules;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Credentials are stored only after the user accepts the endpoint preview. */
final class Account {
    private static final String KEY = "broker.profile.v1";
    private final SharedPreferences prefs;
    final Rules rules;

    Account(Context context) {
        prefs = context.getSharedPreferences("broker", Context.MODE_PRIVATE);
        rules =
                Bridge.openRules(
                        new File(context.getNoBackupFilesDir(), "rules").getAbsolutePath());
    }

    boolean hasLink() {
        return prefs.contains("sealed");
    }

    boolean automatic() {
        return prefs.getBoolean("automatic", false);
    }

    boolean paused() {
        return prefs.getBoolean("paused", true);
    }

    boolean mayRecover() {
        return hasLink() && automatic() && !paused();
    }

    String displayLabel(BrokerVpn.State state) {
        return state == BrokerVpn.State.IDLE && paused() && automatic() && hasLink()
                ? BrokerVpn.State.PAUSED.label
                : state.label;
    }

    void automatic(boolean on) {
        prefs.edit().putBoolean("automatic", on).apply();
    }

    void pause(boolean paused) {
        prefs.edit().putBoolean("paused", paused).commit();
    }

    private KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private SecretKey key(boolean create) throws Exception {
        SecretKey key = (SecretKey) store().getKey(KEY, null);
        if (key != null || !create) return key;
        KeyGenerator generator =
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(
                new KeyGenParameterSpec.Builder(
                                KEY, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .build());
        return generator.generateKey();
    }

    synchronized void save(String raw) throws Exception {
        Bridge.previewLink(raw);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key(true));
        byte[] encrypted = c.doFinal(raw.getBytes(StandardCharsets.UTF_8));
        if (!prefs.edit()
                .putString("iv", Base64.encodeToString(c.getIV(), Base64.NO_WRAP))
                .putString("sealed", Base64.encodeToString(encrypted, Base64.NO_WRAP))
                .putBoolean("paused", true)
                .commit()) {
            throw new IllegalStateException("Unable to save connection");
        }
    }

    synchronized String read() throws Exception {
        if (!hasLink()) throw new IllegalStateException("No profile");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        byte[] iv = Base64.decode(prefs.getString("iv", ""), Base64.NO_WRAP);
        c.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, iv));
        return new String(
                c.doFinal(Base64.decode(prefs.getString("sealed", ""), Base64.NO_WRAP)),
                StandardCharsets.UTF_8);
    }

    synchronized void remove() throws Exception {
        if (!prefs.edit().clear().commit())
            throw new IllegalStateException("Unable to remove connection");
        store().deleteEntry(KEY);
    }
}
