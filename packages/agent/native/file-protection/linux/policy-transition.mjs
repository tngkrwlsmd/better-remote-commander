// Serializes the trusted controller's activation and worker admission.
// This does not replace the native controller lock or filesystem enforcement.
export class PolicyTransition {
 #state='unavailable';
 #epoch=0;
 #waiters=[];
 idle(){return this.changing?new Promise(resolve=>this.#waiters.push(resolve)):Promise.resolve();}
 #settle(){for(const resolve of this.#waiters.splice(0))resolve();}
 get ready(){return this.#state==='ready';}
 get changing(){return this.#state==='changing';}
 assertReady(){if(!this.ready)throw Error('Protected worker unavailable');}
 async change(action){
  if(this.changing)throw Error('Policy change already in progress');
  this.#state='changing';++this.#epoch;
  try{
   const value=await action();
   this.#state='ready';return value;
  }catch(e){this.#state='unavailable';throw e;}finally{this.#settle();}
 }
 async admit(verify,invoke,onFailure){
  this.assertReady();const epoch=this.#epoch;
  try{await verify();}
  catch(e){
   if(this.ready&&epoch===this.#epoch){
    // Keep the transition exclusively owned until cleanup settles.
    this.#state='changing';++this.#epoch;
    try{await onFailure();}finally{this.#state='unavailable';this.#settle();}
   }
   throw e;
  }
  if(!this.ready||epoch!==this.#epoch)throw Error('Policy changed during worker admission');
  return invoke();
 }
}
