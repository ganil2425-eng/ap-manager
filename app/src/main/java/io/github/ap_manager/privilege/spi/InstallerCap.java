/*
 * Privilege layer — service provider interface.
 */
package io.github.ap_manager.privilege.spi;

import io.github.ap_manager.privilege.api.InstallerSession;
import android.content.Context;

/** Backend can silently install packages. */
public interface InstallerCap extends Capability {
    InstallerSession openInstaller(Context context);
}
