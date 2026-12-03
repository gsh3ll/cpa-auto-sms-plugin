package autosms

import (
	"context"
	"time"
)

type stageReporter struct {
	manager   *Manager
	accountID string
}

func (r stageReporter) Check(key, status, detail string) {
	r.manager.setCheck(r.accountID, key, status, detail)
}

func (r stageReporter) Log(level, message string) {
	r.manager.mu.Lock()
	defer r.manager.mu.Unlock()
	var email string
	for _, account := range r.manager.state.Accounts {
		if account != nil && account.ID == r.accountID {
			email = account.Email
			break
		}
	}
	r.manager.appendLogLocked(level, maskEmail(email), message)
	r.manager.persistLocked()
}

func (m *Manager) runAccount(ctx context.Context, account *Account, config Config) error {
	reporter := stageReporter{manager: m, accountID: account.ID}
	copyAccount := *account
	copyAccount.Checks = map[string]*Check{}
	for key, value := range account.Checks {
		if value == nil {
			continue
		}
		copied := *value
		copyAccount.Checks[key] = &copied
	}
	credential, errRun := runOAuthFlow(ctx, config, &copyAccount, reporter)
	if errRun != nil {
		return errRun
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, item := range m.state.Accounts {
		if item == nil || item.ID != account.ID {
			continue
		}
		item.CredentialPath = credential.Path
		item.CredentialName = credential.Name
		item.PhoneMasked = credential.PhoneMasked
		item.Stage = "凭证已确认"
		item.Message = "OAuth 文件已写入 CPA 凭证目录"
		item.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		ensureStatus(item)
		item.Checks["credential"].Status = "ok"
		item.Checks["credential"].Detail = credential.Name
		item.Checks["credential"].UpdatedAt = item.UpdatedAt
		break
	}
	return nil
}
