// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/kirpicheff/anyui"
	"github.com/xalanawer/net-bridge/internal/update"
)

type appUpdateState struct {
	busy, checked bool
	candidate     *verifiedUpdate
	err           error
}

func (d *desktop) updateCopy(ru, en string) string {
	if d.lang() == langEN {
		return en
	}
	return ru
}

func (d *desktop) updateDescription() string {
	txt := d.updateCopy
	switch err := d.update.err; {
	case errors.Is(err, errUpdateElevated):
		return txt("Перезапустите NetBridge без прав администратора.", "Restart NetBridge without administrator privileges.")
	case errors.Is(err, errUpdateGit):
		return txt("Для приватного репозитория нужен Git for Windows со входом в GitHub.", "Private repository updates require Git for Windows signed in to GitHub.")
	case errors.Is(err, errUpdateLocation):
		return txt("Установите NetBridge для текущего пользователя в локальную папку вне облачного диска.", "Install NetBridge for the current user in a local folder outside cloud storage.")
	case errors.Is(err, errUpdatePull):
		return txt("Не удалось получить обновление с GitHub. Проверьте сеть и доступ к xalanawer/net-bridge.", "Could not fetch updates from GitHub. Check your network and access to xalanawer/net-bridge.")
	case errors.Is(err, context.DeadlineExceeded):
		return txt("GitHub не ответил вовремя. Повторите проверку.", "GitHub timed out. Try again.")
	case errors.Is(err, errUpdateRollback):
		return txt("Не удалось восстановить все файлы. Сохраните папку .netbridge-backup и переустановите клиент.", "Restore incomplete. Keep the .netbridge-backup folder and reinstall.")
	case errors.Is(err, update.ErrPackage), errors.Is(err, errUpdateCheck):
		return txt("Подпись или содержимое пакета не прошли проверку.", "The package signature or contents could not be verified.")
	case errors.Is(err, errUpdateOlder):
		return txt("В GitHub находится более старая версия. Установка отменена.", "GitHub has an older version. Installation cancelled.")
	case errors.Is(err, update.ErrVersion):
		return txt("Обновление доступно для стабильных версий X.Y.Z.", "Updates require a stable X.Y.Z version.")
	case err != nil:
		return txt("Обновление не установлено. Проверьте права на папку и свободное место.", "Update failed. Check folder permissions and free space.")
	}
	if d.update.busy {
		if d.update.candidate != nil {
			return txt("Проверяем файлы перед перезапуском…", "Checking files before restart…")
		}
		return txt("Проверяем обновления на GitHub…", "Checking GitHub for updates…")
	}
	if candidate := d.update.candidate; candidate != nil {
		if d.state.Phase == "ready" || d.state.CanStop {
			return txt("Отключитесь для установки версии ", "Disconnect to install version ") + candidate.version
		}
		return fmt.Sprintf(txt("Доступна версия %s.", "Version %s is available."), candidate.version)
	}
	if d.update.checked {
		return txt("Установлена последняя версия.", "You have the latest version.")
	}
	return txt("Проверка по запросу через GitHub.", "Check GitHub on demand.")
}

func (d *desktop) drawApplicationUpdate(u *anyui.UI) {
	txt := d.updateCopy
	label := txt("Обновить приложение", "Update application")
	installing := d.update.candidate != nil
	if installing {
		label = txt("Установить и перезапустить", "Install and restart")
	}
	if d.update.busy {
		if installing {
			label = txt("Устанавливаем…", "Installing…")
		} else {
			label = txt("Проверяем…", "Checking…")
		}
	}
	disabled := d.update.busy || d.view.TestClient || d.dialogOpen.Load() || d.settingsLocked() || (installing && (d.state.Phase == "ready" || d.state.CanStop))
	uiGroupSection(u, txt("Обновления", "Updates"), func() {
		u.PaddingXY(14, 12, func() {
			u.Column(spaceSM, func() {
				u.Label("NetBridge "+appVersion, anyui.FontSize(fontBody), anyui.TextColor(uiPalette.TextPrimary))
				col := uiPalette.TextSecondary
				if d.update.err != nil {
					col = uiPalette.StatusDanger
				}
				u.Label(d.updateDescription(), anyui.FontSize(fontCaption), anyui.TextColor(col), anyui.FillWidth(), anyui.WordWrap())
				if uiButton(u, "update-application", label, btnSecondary, disabled, anyui.FillWidth(), anyui.Height(32), anyui.FontSize(fontCaption)) {
					d.beginUpdate()
				}
			})
		})
	})
}

// Keep network and file verification off the rendering thread. All view state
// is owned by the UI. Before committing, check the session and drafts again.
func (d *desktop) beginUpdate() {
	if d.update.busy || d.view.TestClient || d.dialogOpen.Load() || d.settingsLocked() {
		return
	}
	candidate := d.update.candidate
	if candidate != nil && (d.protectDraft() || d.state.Phase == "ready" || d.state.CanStop) {
		return
	}
	d.update.busy = true
	d.update.err = nil
	a := d.controller
	go func() {
		if candidate == nil {
			next, err := fetchUpdate(a.ctx, appVersion)
			d.dispatchUI(func() { d.update = appUpdateState{candidate: next, checked: err == nil, err: err} })
			return
		}
		exe, err := os.Executable()
		var stage *updateStage
		if err == nil {
			stage, err = prepareUpdate(a.ctx, candidate, exe, appVersion)
		}
		if stage == nil {
			d.dispatchUI(func() { d.update = appUpdateState{err: err} })
			return
		}
		// Also clean up when the desktop has already stopped dispatching callbacks.
		finished := make(chan struct{})
		var handle sync.Once
		d.dispatchUI(func() {
			defer close(finished)
			active := false
			handle.Do(func() { active = true })
			if !active {
				return
			}
			defer stage.discard()
			d.update.busy = false
			if (d.page != pageSettings && d.page != pageWelcome) || d.protectDraft() || d.hasModalOpen() || d.dialogOpen.Load() || d.view.TestClient {
				return
			}
			a.mu.Lock()
			if a.ctx.Err() != nil || a.run != nil || a.taskDone != nil || a.reconnect {
				a.mu.Unlock()
				return
			}
			stage.protectProfile(a.profile)
			err := stage.commit(func(exe string) error { return restartUpdatedClient(exe, d.profileOverride) })
			if err == nil {
				a.cancel()
			}
			a.mu.Unlock()
			if err != nil {
				d.update = appUpdateState{err: err}
				return
			}
			d.quit()
		})
		select {
		case <-finished:
		case <-d.done:
			handle.Do(stage.discard)
		}
	}()
}
