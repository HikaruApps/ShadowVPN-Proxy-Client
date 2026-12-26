package main

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
)

// Overrides only change the peer for new streams. Existing connections
// retain their outbound and the same Wintun adapter, DNS and WFP session.
func (w *worker) switchInPool(ctx context.Context, r request, test func(context.Context) error) (bool, error) {
	if len(w.pool) == 0 || isAutoProfileID(r.ProfileID) {
		return false, nil
	}
	old := *w.lastConnect
	old.ID, old.Method, old.ProfileID, old.AutoProfileIDs = r.ID, r.Method, r.ProfileID, r.AutoProfileIDs
	if !reflect.DeepEqual(old, r) {
		return false, nil
	}
	router, ok := w.instance.GetFeature(routing.RouterType()).(routing.BalancerOverrider)
	if !ok {
		return false, nil
	}
	for _, candidate := range w.pool {
		if candidate.ID != r.ProfileID {
			continue
		}
		tag := "auto-" + candidate.ID
		probe, cancel := context.WithTimeout(session.SetForcedOutboundTagToContext(ctx, tag), 9*time.Second)
		defer cancel()
		if err := test(probe); err != nil {
			return true, errors.New("Новый сервер не ответил. Сохранено текущее подключение")
		}
		if err := w.checkProxyOwnership(); err != nil {
			return true, err
		}
		if err := router.SetOverrideTarget("shadow-auto", tag); err != nil {
			return false, nil
		}
		w.stopAutoMonitor()
		w.setActiveProfile(candidate)
		w.recent = rememberCandidate(w.recent, candidate.ID)
		r.Method = "connect"
		r.ID = 0
		w.lastConnect = &r
		return true, nil
	}
	return false, nil
}

func (w *worker) switchServer(ctx context.Context, r request) error {
	if w.instance == nil || w.lastConnect == nil {
		return errors.New("VPN уже отключён")
	}
	if err := w.checkProxyOwnership(); err != nil {
		return err
	}
	previous := *w.lastConnect
	if r.KillSwitch != previous.KillSwitch || r.ConnectionMode != previous.ConnectionMode {
		return errors.New("Сначала отключитесь для смены режима или Kill Switch")
	}
	if handled, err := w.switchInPool(ctx, r, func(probe context.Context) error {
		return probeThroughInstance(probe, w.instance, 9*time.Second)
	}); handled {
		return err
	}
	err := w.connect(ctx, r)
	if err == nil {
		return nil
	}
	if w.instance != nil {
		return errors.New(err.Error() + ". Прежнее подключение сохранено")
	}
	if errors.Is(err, errProxyChanged) {
		w.cancelReconnect()
		return err
	}
	w.logf("switch failed, restoring previous configuration: %v", err)
	previous.Method = "connect"
	if retry := w.connect(ctx, previous); retry == nil {
		w.send(map[string]any{"event": "profile", "profile": w.currentActiveProfile(), "reason": "rollback"})
		return errors.New("Новый сервер недоступен. Восстановлено прежнее подключение")
	}
	if previous.KillSwitch && w.killSwitch != nil {
		w.lastConnect = &previous
		w.setState("reconnecting")
		w.scheduleRetry(ctx)
		return errors.New("Восстанавливаем прежнее подключение. Kill Switch остаётся включён")
	}
	_ = w.close()
	w.setState("disconnected")
	w.cancelReconnect()
	return errors.New("Не удалось подключиться к новому или предыдущему серверу")
}
