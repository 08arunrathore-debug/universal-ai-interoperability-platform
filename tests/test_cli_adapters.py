import json
import unittest
from unittest.mock import AsyncMock, patch

from platform_core.cli_adapters import CodexExecutionAdapter, ClaudeExecutionAdapter, ProviderExecutionUnavailable
from platform_core.coding_runtime import IsolatedCodingRuntime


class CliAdapterTests(unittest.IsolatedAsyncioTestCase):
    async def test_codex_command_protocol_and_untrusted_result(self):
        runtime = IsolatedCodingRuntime(); adapter = CodexExecutionAdapter(runtime)
        stdout = '\n'.join(json.dumps(event) for event in [
            {'type':'thread.started','thread_id':'fixture'},
            {'type':'item.completed','item':{'type':'agent_message','text':'Proposed patch'}},
            {'type':'turn.completed','usage':{'input_tokens':4,'output_tokens':2}}])
        with patch.object(runtime,'run',new_callable=AsyncMock,return_value={'exit_code':0,'stdout':stdout}) as run:
            result = await adapter.execute({'objective':'Propose a fix','context':'Untrusted source'})
            self.assertEqual(result['text'],'Proposed patch')
            self.assertEqual(result['usage']['completion_tokens'],2)
            self.assertEqual(result['trust_level'],'untrusted')
            self.assertEqual(run.call_args.args[0],{})
            self.assertIn('read-only',run.call_args.args[1])
            self.assertNotIn('Untrusted source',' '.join(run.call_args.args[1]))
            self.assertIn('Untrusted source',run.call_args.kwargs['stdin'])

    async def test_claude_disables_tools_and_normalizes_json(self):
        runtime = IsolatedCodingRuntime(); adapter = ClaudeExecutionAdapter(runtime)
        stdout = json.dumps({'type':'result','subtype':'success','is_error':False,'result':'Proposed code',
                             'usage':{'input_tokens':3,'output_tokens':2}})
        with patch.object(runtime,'run',new_callable=AsyncMock,return_value={'exit_code':0,'stdout':stdout}):
            result = await adapter.execute({'objective':'Propose code','context':''})
        self.assertEqual(result['text'],'Proposed code')
        self.assertEqual(adapter.command()[adapter.command().index('--tools')+1],'')
        self.assertIn('--bare',adapter.command())

    async def test_failure_no_fallback_and_strict_configuration(self):
        runtime = IsolatedCodingRuntime()
        for cls in (CodexExecutionAdapter,ClaudeExecutionAdapter):
            with self.assertRaises(TypeError): cls(object())
            with self.assertRaises(ValueError): cls(runtime,binary='/home/operator/provider')
            adapter = cls(runtime)
            for response in ({'exit_code':1,'stdout':'provider secret'}, {'exit_code':0,'stdout':'incomplete'}):
                with patch.object(runtime,'run',new_callable=AsyncMock,return_value=response) as run:
                    with self.assertRaises(ProviderExecutionUnavailable) as error:
                        await adapter.execute({'objective':'Propose code','context':''})
                    self.assertNotIn('secret',str(error.exception)); self.assertEqual(run.await_count,1)
            with self.assertRaises(ValueError): adapter.validate({'objective':'task','context':'','env':{'KEY':'secret'}})
