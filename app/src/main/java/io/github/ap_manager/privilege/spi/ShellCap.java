/*
 * Privilege layer — service provider interface.
 */
package io.github.ap_manager.privilege.spi;

import io.github.ap_manager.privilege.api.ShellSession;

/** Backend can execute shell commands. */
public interface ShellCap extends Capability {
    ShellSession openShell();
}
