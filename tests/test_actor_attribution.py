"""Bearer callers must be attributed to the token owner in the audit trail.

The archive paths of server delete and protocol uninstall used to pass a
literal ``True`` to ``_actor_id()``, which records the caller as ``'admin'``
instead of the real token owner. This is a static contract test: the two
endpoints need a full HTTP + SSH harness to reach the commit, while the
regression itself is exactly "the second argument is not the resolved actor".
"""
import ast
import os
import unittest


APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'app.py')


def _calls(tree, name):
    return [node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name) and node.func.id == name]


class ActorAttributionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(APP, encoding='utf-8') as handle:
            cls.tree = ast.parse(handle.read(), APP)

    def test_no_call_passes_a_literal_instead_of_the_actor(self):
        for call in _calls(self.tree, '_actor_id'):
            for argument in call.args:
                self.assertNotIsInstance(
                    argument, ast.Constant,
                    '_actor_id() must receive the resolved actor, not a literal')

    def test_archive_paths_pass_a_resolved_actor(self):
        actors = [call for call in _calls(self.tree, '_actor_id')]
        # Both archive paths (server delete and protocol uninstall) plus the
        # connection removal/unlink paths resolve an actor first.
        self.assertGreaterEqual(len(actors), 4)
        for call in actors:
            self.assertEqual(len(call.args), 2)
            self.assertIsInstance(call.args[1], ast.Name)


if __name__ == '__main__':
    unittest.main()
