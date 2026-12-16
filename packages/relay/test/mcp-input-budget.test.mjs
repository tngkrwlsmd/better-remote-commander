import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mcpInputWithinBudget,MAX_MCP_INPUT_ELEMENTS,MAX_MCP_INPUT_DEPTH} from '../dist/mcp/input-budget.js';

test('normal nested job arguments and large strings retain existing byte limits',()=>{
  assert.equal(mcpInputWithinBudget({jsonrpc:'2.0',method:'tools/call',params:{name:'jobs',arguments:{steps:Array.from({length:50},()=>({command:'echo test'}))}}}),true);
  assert.equal(mcpInputWithinBudget({text:'x'.repeat(2*1024*1024)}),true);
  assert.equal(mcpInputWithinBudget(null),true);
});
test('array and object element limits include the full request',()=>{
  assert.equal(mcpInputWithinBudget(Array(MAX_MCP_INPUT_ELEMENTS).fill(0)),true);
  assert.equal(mcpInputWithinBudget(Array(MAX_MCP_INPUT_ELEMENTS+1).fill(0)),false);
  assert.equal(mcpInputWithinBudget({a:Array(MAX_MCP_INPUT_ELEMENTS).fill(0)}),false);
  const object=Object.fromEntries(Array.from({length:MAX_MCP_INPUT_ELEMENTS+1},(_,i)=>['k'+i,0]));
  assert.equal(mcpInputWithinBudget(object),false);
});
test('depth is bounded without recursion',()=>{
  let value={};
  for(let i=0;i<MAX_MCP_INPUT_DEPTH;i++) value={child:value};
  assert.equal(mcpInputWithinBudget(value),true);
  assert.equal(mcpInputWithinBudget({child:value}),false);
});
