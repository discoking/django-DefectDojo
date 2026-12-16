from django.urls import re_path

from dojo.connectors.ui import views

urlpatterns = [
    re_path(r"^connectors/add$", views.new_connector, name="add_connector"),
    re_path(r"^connectors/(?P<cid>\d+)/edit$", views.edit_connector, name="edit_connector"),
    re_path(r"^connectors/(?P<cid>\d+)/delete$", views.delete_connector, name="delete_connector"),
    re_path(r"^connectors/(?P<cid>\d+)/runs$", views.connector_runs, name="connector_runs"),
    re_path(r"^connectors/(?P<cid>\d+)/test$", views.test_connector_view, name="test_connector"),
    re_path(r"^connectors/(?P<cid>\d+)/run$", views.run_connector_view, name="run_connector"),
    re_path(r"^connectors$", views.connectors, name="connectors"),
]
