from django.urls import path

from .agent_api import AgentCommandResultView, AgentPendingCommandsView

urlpatterns = [
    path("commands/pending/", AgentPendingCommandsView.as_view(), name="agent-commands-pending"),
    path("commands/<uuid:command_id>/result/", AgentCommandResultView.as_view(), name="agent-command-result"),
]
