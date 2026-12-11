"""Abstract provider interfaces and runtime account registry."""

from __future__ import annotations

from abc import ABC, abstractmethod

from mail_hub.config import AccountConfig, HubConfig
from mail_hub.models import (
    AccountSummary,
    ActionResult,
    CalendarEvent,
    CalendarEventInput,
    CalendarEventPatch,
    CalendarInfo,
    DraftInfo,
    DraftRequest,
    DraftSnapshot,
    FolderInfo,
    HealthStatus,
    MailHubError,
    MessageDetail,
    MessageSummary,
    SearchQuery,
    SendResult,
)


class MailProvider(ABC):
    account_id: str

    @abstractmethod
    def list_folders(self) -> list[FolderInfo]: ...

    @abstractmethod
    def search_messages(self, query: SearchQuery) -> list[MessageSummary]: ...

    @abstractmethod
    def get_message(self, message_id: str, folder: str | None = None) -> MessageDetail: ...

    @abstractmethod
    def get_thread(self, thread_id: str) -> list[MessageDetail]: ...

    @abstractmethod
    def move_message(self, message_id: str, source_folder: str, target_folder: str) -> ActionResult: ...

    @abstractmethod
    def update_flags(
        self,
        message_id: str,
        folder: str,
        is_read: bool | None = None,
        is_flagged: bool | None = None,
    ) -> ActionResult: ...

    @abstractmethod
    def create_draft(self, draft: DraftRequest) -> DraftInfo: ...

    @abstractmethod
    def get_draft(self, draft_id: str) -> DraftSnapshot: ...

    @abstractmethod
    def send_draft(self, draft_id: str, snapshot: DraftSnapshot) -> SendResult: ...

    @abstractmethod
    def delete_message(self, message_id: str, folder: str, permanent: bool = False) -> ActionResult: ...

    @abstractmethod
    def health_check(self) -> HealthStatus: ...


class CalendarProvider(ABC):
    account_id: str

    @abstractmethod
    def list_calendars(self) -> list[CalendarInfo]: ...

    @abstractmethod
    def list_events(self, calendar_id: str, start_iso: str, end_iso: str) -> list[CalendarEvent]: ...

    @abstractmethod
    def create_event(self, calendar_id: str, event: CalendarEventInput) -> CalendarEvent: ...

    @abstractmethod
    def update_event(self, calendar_id: str, event_id: str, patch: CalendarEventPatch) -> CalendarEvent: ...

    @abstractmethod
    def delete_event(self, calendar_id: str, event_id: str) -> ActionResult: ...

    @abstractmethod
    def health_check(self) -> HealthStatus: ...


class ProviderRegistry:
    """Builds and resolves configured MailProvider and CalendarProvider instances."""

    def __init__(self, config: HubConfig) -> None:
        self.config = config
        self._mail_providers: dict[str, MailProvider] = {}
        self._calendar_providers: dict[str, CalendarProvider] = {}
        self._account_configs: dict[str, AccountConfig] = {}

        from mail_hub.providers.caldav import CalDavProvider
        from mail_hub.providers.google_provider import GoogleProvider
        from mail_hub.providers.imap_smtp import ImapSmtpProvider

        for acct in config.accounts:
            if not acct.enabled:
                continue
            self._account_configs[acct.id] = acct
            if acct.type == "imap_smtp":
                self._mail_providers[acct.id] = ImapSmtpProvider(acct)
            elif acct.type == "caldav":
                self._calendar_providers[acct.id] = CalDavProvider(acct)
            elif acct.type == "google":
                gp = GoogleProvider(acct, config.data_dir)
                self._mail_providers[acct.id] = gp
                self._calendar_providers[acct.id] = gp

    def register_provider(
        self,
        cfg: AccountConfig,
        mail_provider: MailProvider | None = None,
        calendar_provider: CalendarProvider | None = None,
    ) -> None:
        """Register or override a provider instance (used in tests or custom wiring)."""
        self._account_configs[cfg.id] = cfg
        if mail_provider is not None:
            self._mail_providers[cfg.id] = mail_provider
        if calendar_provider is not None:
            self._calendar_providers[cfg.id] = calendar_provider

    def get_account_config(self, account_id: str) -> AccountConfig:
        cfg = self._account_configs.get(account_id)
        if cfg is None:
            raise MailHubError("ACCOUNT_NOT_FOUND", f"Account '{account_id}' is not configured.")
        return cfg

    def get_mail_provider(self, account_id: str) -> MailProvider:
        self.get_account_config(account_id)
        prov = self._mail_providers.get(account_id)
        if prov is None:
            raise MailHubError(
                "CAPABILITY_UNSUPPORTED",
                f"Account '{account_id}' does not support mail operations.",
            )
        return prov

    def get_calendar_provider(self, account_id: str) -> CalendarProvider:
        self.get_account_config(account_id)
        prov = self._calendar_providers.get(account_id)
        if prov is None:
            raise MailHubError(
                "CAPABILITY_UNSUPPORTED",
                f"Account '{account_id}' does not support calendar operations.",
            )
        return prov

    def all_mail_account_ids(self) -> list[str]:
        return list(self._mail_providers.keys())

    def all_calendar_account_ids(self) -> list[str]:
        return list(self._calendar_providers.keys())

    def list_accounts(self, check_health: bool = False) -> list[AccountSummary]:
        summaries: list[AccountSummary] = []
        for acct_id, cfg in self._account_configs.items():
            caps: list[str] = []
            if acct_id in self._mail_providers:
                caps.append("mail")
            if acct_id in self._calendar_providers:
                caps.append("calendar")

            health: HealthStatus | None = None
            if check_health:
                prov = self._mail_providers.get(acct_id) or self._calendar_providers.get(acct_id)
                if prov is not None:
                    health = prov.health_check()

            summaries.append(
                AccountSummary(
                    id=cfg.id,
                    display_name=cfg.display_name,
                    type=cfg.type,
                    email=cfg.email or cfg.username,
                    capabilities=caps,
                    allow_hard_delete=cfg.allow_hard_delete,
                    health=health,
                )
            )
        return summaries
