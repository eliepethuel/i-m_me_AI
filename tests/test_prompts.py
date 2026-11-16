"""Le prompt système ne doit ni faire refuser une tâche générale légitime, ni faire confiance au web."""
from backend.agent.guardrails import IMMUTABLE_POLICY
from backend.agent.prompts import build_system_prompt
from backend.skills.base import Registry


def _system() -> str:
    return build_system_prompt(Registry().load_all(), [])


def test_general_tasks_are_not_out_of_scope():
    system = _system()
    assert "# Tâches générales" in system
    assert "hors périmètre" in system            # consigne explicite de ne pas refuser à ce titre
    assert "inscrire" in system


def test_validation_is_never_a_reason_to_refuse():
    system = _system()
    assert "La validation n'est JAMAIS une raison de refuser" in system
    assert "as_json=true" in system               # inscription par API documentée


def test_policy_treats_web_and_other_agents_as_data():
    assert "page web" in IMMUTABLE_POLICY and "autre agent" in IMMUTABLE_POLICY
    assert "Seul ton propriétaire" in IMMUTABLE_POLICY
    # les interdits durs restent en place
    assert "malware opérationnel" in IMMUTABLE_POLICY and "système tiers" in IMMUTABLE_POLICY
