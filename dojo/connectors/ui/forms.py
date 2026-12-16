from django import forms
from django.utils.translation import gettext_lazy as _

from dojo.connectors.clients.registry import CLIENTS
from dojo.connectors.clients.tenable_io import SEVERITIES as TENABLE_SEVERITIES
from dojo.connectors.clients.wiz import DATASETS as WIZ_DATASETS
from dojo.connectors.models import Connector
from dojo.models import Dojo_User, Engagement

# Credential form field -> (vendor credential name, connector type). The form shows all of them
# and the template hides the ones that do not belong to the selected type.
CREDENTIAL_FIELDS = {
    "wiz_client_id": ("client_id", "wiz"),
    "wiz_client_secret": ("client_secret", "wiz"),
    "tenable_access_key": ("access_key", "tenable_io"),
    "tenable_secret_key": ("secret_key", "tenable_io"),
}
SECRET_FIELDS = ("wiz_client_secret", "tenable_secret_key")


class ConnectorForm(forms.ModelForm):

    """
    Create or edit a connector.

    Secrets are never shown. On edit, leaving the credential fields empty keeps the stored ones;
    filling them in replaces all of that vendor's credentials.
    """

    wiz_client_id = forms.CharField(label=_("Client ID"), required=False)
    wiz_client_secret = forms.CharField(label=_("Client secret"), required=False, widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    wiz_datasets = forms.MultipleChoiceField(
        label=_("Wiz data"), required=False, choices=[(d, d.capitalize()) for d in WIZ_DATASETS],
        initial=list(WIZ_DATASETS), widget=forms.CheckboxSelectMultiple,
    )
    wiz_project_id = forms.CharField(label=_("Wiz project ID"), required=False, help_text=_("Only import this Wiz project."))
    wiz_auth_url = forms.URLField(label=_("Wiz authentication URL"), required=False, help_text=_("Leave empty for https://auth.app.wiz.io/oauth/token"))

    tenable_access_key = forms.CharField(label=_("Access key"), required=False)
    tenable_secret_key = forms.CharField(label=_("Secret key"), required=False, widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password"}))
    tenable_severities = forms.MultipleChoiceField(
        label=_("Tenable.io severities"), required=False, choices=[(s, s.capitalize()) for s in TENABLE_SEVERITIES],
        widget=forms.CheckboxSelectMultiple, help_text=_("Leave all unticked to import every severity."),
    )

    class Meta:
        model = Connector
        fields = ["label", "connector_type", "base_url", "engagement", "run_as", "environment", "minimum_severity", "schedule_hours", "enabled"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["engagement"].queryset = Engagement.objects.select_related("product").order_by("product__name", "name")
        self.fields["engagement"].label_from_instance = lambda e: f"{e.product.name} / {e.name}"
        self.fields["run_as"].queryset = Dojo_User.objects.filter(is_active=True).order_by("username")
        self.fields["run_as"].required = True
        from dojo.models import Finding  # noqa: PLC0415
        self.fields["minimum_severity"] = forms.ChoiceField(choices=[(s, s) for s in reversed(Finding.SEVERITIES)], initial="Info")
        self.is_edit = bool(self.instance.pk)
        if self.is_edit:
            # The Test the connector imports into belongs to one vendor.
            self.fields["connector_type"].disabled = True
            for name in SECRET_FIELDS:
                self.fields[name].help_text = _("Leave empty to keep the stored secret.")
            config = self.instance.config or {}
            self.initial.update({
                "wiz_datasets": config.get("datasets") or list(WIZ_DATASETS),
                "wiz_project_id": config.get("project_id", ""),
                "wiz_auth_url": config.get("auth_url", ""),
                "tenable_severities": config.get("severities", []),
            })

    def clean_base_url(self):
        url = self.cleaned_data.get("base_url", "")
        if url and not url.startswith("https://"):
            raise forms.ValidationError(_("The API URL must use https://"))
        return url

    def clean_wiz_auth_url(self):
        url = self.cleaned_data.get("wiz_auth_url", "")
        if url and not url.startswith("https://"):
            raise forms.ValidationError(_("The authentication URL must use https://"))
        return url

    def _entered_credentials(self, connector_type):
        return {
            vendor_name: self.cleaned_data[field]
            for field, (vendor_name, field_type) in CREDENTIAL_FIELDS.items()
            if field_type == connector_type and self.cleaned_data.get(field)
        }

    def clean(self):
        cleaned = super().clean()
        connector_type = cleaned.get("connector_type") or self.instance.connector_type
        if connector_type not in CLIENTS:
            return cleaned
        entered = self._entered_credentials(connector_type)
        required = CLIENTS[connector_type].required_credentials
        # New connector, or credentials being replaced: every secret of the vendor must be given.
        if entered or not self.is_edit:
            for name in required:
                if not entered.get(name):
                    field = next(f for f, (v, t) in CREDENTIAL_FIELDS.items() if t == connector_type and v == name)
                    self.add_error(field, _("This field is required."))
        cleaned["_credentials"] = entered
        return cleaned

    def _config(self, connector_type):
        data = self.cleaned_data
        if connector_type == "wiz":
            config = {"datasets": data.get("wiz_datasets") or list(WIZ_DATASETS)}
            if data.get("wiz_project_id"):
                config["project_id"] = data["wiz_project_id"]
            if data.get("wiz_auth_url"):
                config["auth_url"] = data["wiz_auth_url"]
            return config
        if connector_type == "tenable_io" and data.get("tenable_severities"):
            return {"severities": data["tenable_severities"]}
        return {}

    def save(self, commit=True):  # noqa: FBT002
        connector = super().save(commit=False)
        # Keep options this form does not edit (for example num_assets set through the API).
        preserved = {k: v for k, v in (connector.config or {}).items() if k not in {"datasets", "project_id", "auth_url", "severities"}}
        connector.config = {**preserved, **self._config(connector.connector_type)}
        if self.cleaned_data.get("_credentials"):
            connector.set_credentials(self.cleaned_data["_credentials"])
        if commit:
            connector.save()
        return connector
