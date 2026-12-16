import logging

from django.contrib import messages
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils.translation import gettext as _
from django.views.decorators.http import require_POST

from dojo.authorization.authorization import user_has_configuration_permission_or_403
from dojo.connectors.clients.base import ConnectorError
from dojo.connectors.models import Connector, ConnectorRun
from dojo.connectors.services import test_connector
from dojo.connectors.tasks import run_connector_task
from dojo.connectors.ui.forms import ConnectorForm
from dojo.models import Engagement
from dojo.utils import add_breadcrumb

logger = logging.getLogger(__name__)

RUN_HISTORY_SHOWN = 50


def connectors(request):
    user_has_configuration_permission_or_403(request.user, "dojo.view_connector")
    confs = Connector.objects.select_related("engagement__product", "test").order_by("label")
    add_breadcrumb(title=_("API Connectors"), top_level=not len(request.GET), request=request)
    return render(request, "dojo/connectors.html", {"confs": confs})


def new_connector(request):
    user_has_configuration_permission_or_403(request.user, "dojo.add_connector")
    if request.method == "POST":
        form = ConnectorForm(request.POST)
        if form.is_valid():
            form.save()
            messages.add_message(request, messages.SUCCESS, _("Connector successfully created."), extra_tags="alert-success")
            return HttpResponseRedirect(reverse("connectors"))
    else:
        form = ConnectorForm(initial={"run_as": request.user.pk, "environment": "Production"})
    add_breadcrumb(title=_("New API Connector"), top_level=False, request=request)
    return render(request, "dojo/new_connector.html", {"form": form, "no_engagements": not Engagement.objects.exists()})


def edit_connector(request, cid):
    user_has_configuration_permission_or_403(request.user, "dojo.change_connector")
    conf = get_object_or_404(Connector, pk=cid)
    if request.method == "POST":
        form = ConnectorForm(request.POST, instance=conf)
        if form.is_valid():
            form.save()
            messages.add_message(request, messages.SUCCESS, _("Connector successfully updated."), extra_tags="alert-success")
            return HttpResponseRedirect(reverse("connectors"))
    else:
        form = ConnectorForm(instance=conf)
    add_breadcrumb(title=_("Edit API Connector"), top_level=False, request=request)
    return render(request, "dojo/edit_connector.html", {"form": form, "conf": conf, "no_engagements": not Engagement.objects.exists()})


def delete_connector(request, cid):
    user_has_configuration_permission_or_403(request.user, "dojo.delete_connector")
    conf = get_object_or_404(Connector, pk=cid)
    if request.method == "POST":
        conf.delete()
        messages.add_message(request, messages.SUCCESS, _("Connector successfully deleted."), extra_tags="alert-success")
        return HttpResponseRedirect(reverse("connectors"))
    add_breadcrumb(title=_("Delete API Connector"), top_level=False, request=request)
    return render(request, "dojo/delete_connector.html", {"conf": conf})


def connector_runs(request, cid):
    user_has_configuration_permission_or_403(request.user, "dojo.view_connector")
    conf = get_object_or_404(Connector, pk=cid)
    runs = ConnectorRun.objects.filter(connector=conf).order_by("-started")[:RUN_HISTORY_SHOWN]
    add_breadcrumb(title=_("API Connector runs"), top_level=False, request=request)
    any_running = any(run.status == ConnectorRun.STATUS_RUNNING for run in runs)
    return render(request, "dojo/connector_runs.html", {"conf": conf, "runs": runs, "shown": RUN_HISTORY_SHOWN, "any_running": any_running})


@require_POST
def test_connector_view(request, cid):
    user_has_configuration_permission_or_403(request.user, "dojo.change_connector")
    conf = get_object_or_404(Connector, pk=cid)
    try:
        message = test_connector(conf)
        messages.add_message(request, messages.SUCCESS, message, extra_tags="alert-success")
    except ConnectorError as exc:
        messages.add_message(request, messages.ERROR, str(exc), extra_tags="alert-danger")
    return HttpResponseRedirect(reverse("connectors"))


@require_POST
def run_connector_view(request, cid):
    user_has_configuration_permission_or_403(request.user, "dojo.change_connector")
    conf = get_object_or_404(Connector, pk=cid)
    run_connector_task.delay(conf.pk, force=True)
    messages.add_message(request, messages.SUCCESS, _("A run of %(label)s has been queued.") % {"label": conf.label}, extra_tags="alert-success")
    return HttpResponseRedirect(reverse("connectors"))
