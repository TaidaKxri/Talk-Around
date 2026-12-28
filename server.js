const express=require('express'),mongoose=require('mongoose'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken');
const {MONGODB_URI,JWT_SECRET,OWNER_EMAIL,OWNER_PASSWORD,OWNER_USERNAME,PORT=3000}=process.env;
if(!MONGODB_URI||!JWT_SECRET)throw Error('Set MONGODB_URI and JWT_SECRET');
const User=mongoose.model('User',new mongoose.Schema({name:String,username:{type:String,unique:true},email:{type:String,unique:true},hash:String,role:{type:String,default:'learner'},active:{type:Boolean,default:true},pv:{type:Number,default:0},seen:Date,google:String,facebook:String,social:Boolean,data:{type:Object,default:{}}},{timestamps:true,minimize:false}));
const Word=mongoose.model('Word',new mongoose.Schema({s:{type:String,unique:true},t:String,p:String,en:String,zh:String,level:Number,deleted:{type:Boolean,default:false}},{timestamps:true}));
const Log=mongoose.model('Log',new mongoose.Schema({by:String,action:String},{timestamps:true}));
const app=express();app.set('trust proxy',1);
app.use('/api/data',express.json({limit:'5mb'}));
app.use(require('compression')(),express.json({limit:'300kb'}),require('cookie-parser')(),express.static('public'));
app.use(['/api/login','/api/register','/api/password'],require('express-rate-limit').rateLimit({windowMs:9e5,limit:20}));
const fail=(c,m)=>{throw Object.assign(Error(m),{status:c})};
const str=(v,min,max,label)=>typeof v=='string'&&v.trim().length>=min&&v.length<=max?v.trim():fail(400,`Check the ${label}`);
const pass=v=>typeof v=='string'&&v.length>=8&&v.length<=72?v:fail(400,'Password needs 8 to 72 characters');
const pub=u=>({id:u.id,name:u.name,username:u.username,email:u.email,role:u.role,active:u.active,social:!!u.social});
const sign=(res,u,keep=true)=>res.cookie('t',jwt.sign({id:u.id,pv:u.pv},JWT_SECRET,{expiresIn:'7d'}),{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV=='production',...(keep?{maxAge:6048e5}:{})});
const auth=(...roles)=>async(req,res,next)=>{let d;try{d=jwt.verify(req.cookies.t,JWT_SECRET)}catch{fail(401,'Please log in')}
 const u=await User.findById(d.id);if(!u||!u.active||u.pv!==d.pv)fail(401,'Please log in');if(roles.length&&!roles.includes(u.role))fail(403,'Not allowed');if(!u.seen||Date.now()-u.seen>6e5)User.updateOne({_id:u._id},{seen:new Date()},{timestamps:false}).catch(()=>{});req.user=u;next()};
const log=(req,action)=>Log.create({by:req.user.username,action});
const uname=v=>{const n=str(v,3,20,'username').toLowerCase();if(!/^[a-z0-9_]+$/.test(n))fail(400,'Username: letters, numbers and _ only');if(/^(admin|administrator|staff|owner|root|superuser|support|system)[0-9_]*$/.test(n))fail(400,'That username is reserved');return n};
async function create(b,role){const username=uname(b.username);
 const email=str(b.email,5,100,'email').toLowerCase();return User.create({name:str(b.name,1,60,'name'),username,email,role,hash:await bcrypt.hash(pass(b.password),12)})}
app.post('/api/register',async(req,res)=>{const u=await create(req.body,'learner');sign(res,u).json(pub(u))});
app.post('/api/login',async(req,res)=>{const id=str(req.body.email,3,100,'username or email').toLowerCase();const u=await User.findOne({$or:[{email:id},{username:id}]});
 if(!u||!u.active||!await bcrypt.compare(String(req.body.password),u.hash))fail(401,'Wrong login or password, or the account is deactivated');sign(res,u,req.body.remember===true).json(pub(u))});
app.post('/api/logout',(req,res)=>res.clearCookie('t').json({}));
app.get('/api/me',auth(),(req,res)=>res.json({...pub(req.user),data:req.user.data}));
app.put('/api/data',auth(),async(req,res)=>{const d=req.body;if(!d||!Array.isArray(d.goals)||typeof d.days!='object')fail(400,'Bad data');req.user.data=d;req.user.markModified('data');await req.user.save();res.json({})});
app.put('/api/password',auth(),async(req,res)=>{if(!req.user.social&&!await bcrypt.compare(String(req.body.old),req.user.hash))fail(400,'Current password is wrong');req.user.hash=await bcrypt.hash(pass(req.body.password),12);req.user.pv++;req.user.social=false;await req.user.save();sign(res,req.user).json({})});
app.put('/api/me',auth(),async(req,res)=>{const b=req.body,u=req.user;if(!u.social&&!await bcrypt.compare(String(b.password),u.hash))fail(400,'Wrong password');const username=uname(b.username);u.set({name:str(b.name,1,60,'name'),username,email:str(b.email,5,100,'email').toLowerCase()});await u.save();res.json({})});
app.delete('/api/me',auth(),async(req,res)=>{if(req.user.role=='owner')fail(400,'The owner account cannot be deleted');if(!req.user.social&&!await bcrypt.compare(String(req.body.password),req.user.hash))fail(400,'Wrong password');await req.user.deleteOne();res.clearCookie('t').json({})});
const staff=['owner','admin','editor'],admins=['owner','admin'];
app.get('/api/words',auth(),async(req,res)=>res.json(await Word.find(staff.includes(req.user.role)&&req.query.trash?{deleted:true}:{deleted:false}).select('s t p en zh level').sort({level:1,p:1}).lean()));
const fields=b=>({s:str(b.s,1,20,'word'),t:str(b.t||b.s,1,20,'traditional form'),p:str(b.p,1,80,'pinyin'),en:str(b.en,1,400,'English definition'),zh:str(b.zh||'',0,400,'Chinese definition'),level:[1,2,3,4,5,6,7,8].includes(+b.level)?+b.level:fail(400,'Choose a level')});
app.post('/api/words',auth(...staff),async(req,res)=>{const w=await Word.create(fields(req.body));await log(req,w.s+' was added');res.json(w)});
app.put('/api/words/:id',auth(...staff),async(req,res)=>{const set=typeof req.body.deleted=='boolean'?{deleted:req.body.deleted}:fields(req.body);const w=await Word.findByIdAndUpdate(req.params.id,set)||fail(404,'Not found');const ch=Object.keys(set).filter(k=>k!='deleted'&&w[k]!==set[k]).map(k=>k=='s'?`${w.s} was changed to ${set.s}`:`${w.s}: ${({t:'traditional',p:'pinyin',en:'English',zh:'Chinese',level:'level'})[k]} “${w[k]??''}” was changed to “${set[k]}”`);await log(req,set.deleted===true?w.s+' was deleted':set.deleted===false?w.s+' was restored':ch.join('; ')||w.s+' was changed');res.json({})});
app.get('/api/users',auth(...admins),async(req,res)=>res.json((await User.find().limit(500)).map(pub)));
// owner manages everyone; admin manages editors and learners
const can=(a,role)=>a.role=='owner'?role!='owner':['editor','learner'].includes(role);
app.post('/api/users',auth(...admins),async(req,res)=>{const role=req.body.role;if(!['admin','editor'].includes(role)||!can(req.user,role))fail(403,'Not allowed');const u=await create(req.body,role);await log(req,'created '+(role=='editor'?'staff':role)+' account '+u.username);res.json(pub(u))});
app.all('/api/users/:id',auth(...admins),async(req,res)=>{const u=await User.findById(req.params.id)||fail(404,'Not found');if(!can(req.user,u.role))fail(403,'Not allowed');
 if(req.method=='DELETE')await u.deleteOne();else if(req.method=='PUT'){const b=req.body;if(b.name!==undefined){if(!['admin','editor','learner'].includes(b.role)||!can(req.user,b.role))fail(403,'Not allowed');u.set({name:str(b.name,1,60,'name'),username:uname(b.username),email:str(b.email,5,100,'email').toLowerCase(),role:b.role})}if(typeof req.body.active=='boolean')u.active=req.body.active;if(req.body.password){u.hash=await bcrypt.hash(pass(req.body.password),12);u.pv++}await u.save()}else fail(405,'No');
 await log(req,(req.method=='DELETE'?'deleted account ':typeof req.body.active=='boolean'?(u.active?'activated ':'deactivated '):req.body.name!==undefined?'edited account ':'reset the password of ')+u.username);res.json({})});
app.get('/api/logs',auth(...staff),async(req,res)=>res.json(await Log.find(req.user.role=='editor'?{action:/( word | was (added|changed|deleted|restored))/}:{}).sort({createdAt:-1}).limit(100).lean()));

// Google and Facebook sign-in (learners only)
const APP=(process.env.APP_URL||'').replace(/\/$/,'');
const P={google:{id:process.env.GOOGLE_CLIENT_ID,secret:process.env.GOOGLE_CLIENT_SECRET,auth:'https://accounts.google.com/o/oauth2/v2/auth',token:'https://oauth2.googleapis.com/token',me:'https://openidconnect.googleapis.com/v1/userinfo',scope:'openid email profile'},
 facebook:{id:process.env.FACEBOOK_APP_ID,secret:process.env.FACEBOOK_APP_SECRET,auth:'https://www.facebook.com/dialog/oauth',token:'https://graph.facebook.com/oauth/access_token',me:'https://graph.facebook.com/me?fields=id,name,email',scope:'email,public_profile'}};
const ready=k=>Boolean(APP&&Object.hasOwn(P,k)&&P[k].id&&P[k].secret);
app.get('/api/providers',(req,res)=>res.json({google:ready('google'),facebook:ready('facebook')}));
app.get('/auth/:p',(req,res)=>{const k=req.params.p;if(!ready(k))return res.redirect('/');const state=require('crypto').randomBytes(24).toString('hex');
 res.cookie('os',state,{httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV=='production',maxAge:6e5});
 res.redirect(P[k].auth+'?'+new URLSearchParams({client_id:P[k].id,redirect_uri:`${APP}/auth/${k}/callback`,response_type:'code',scope:P[k].scope,state}))});
app.get('/auth/:p/callback',async(req,res)=>{const k=req.params.p,back=e=>res.redirect('/?signin='+e);try{
 if(!ready(k)||!req.query.code||!req.cookies.os||req.query.state!==req.cookies.os)return back('failed');res.clearCookie('os');
 const t=await(await fetch(P[k].token,{method:'POST',body:new URLSearchParams({client_id:P[k].id,client_secret:P[k].secret,code:String(req.query.code),redirect_uri:`${APP}/auth/${k}/callback`,grant_type:'authorization_code'})})).json();
 if(!t.access_token)return back('failed');const i=await(await fetch(P[k].me,{headers:{Authorization:'Bearer '+t.access_token}})).json();
 const pid=String(i.sub||i.id||''),email=String(i.email||'').toLowerCase();if(!pid)return back('failed');
 let u=await User.findOne({[k]:pid});
 if(!u){if(!email||(k=='google'&&i.email_verified!==true))return back('noemail');if(await User.exists({email}))return back('exists');
  u=await User.create({name:String(i.name||'Learner').slice(0,60),username:'user_'+require('crypto').randomBytes(5).toString('hex'),email,role:'learner',social:true,[k]:pid,hash:await bcrypt.hash(require('crypto').randomBytes(32).toString('hex'),12)})}
 if(!u.active||u.role!='learner')return back('failed');sign(res,u).redirect('/')}catch(e){console.error(e.message);back('failed')}});
app.get('/api/stats',auth(...staff),async(req,res)=>{const us=await User.find({role:'learner'}).select('username seen data.days').lean();
 const days=Array.from({length:14},(_,i)=>{const d=new Date;d.setDate(d.getDate()-(13-i));return d.toDateString()});const count=u=>Object.values(u.data?.days||{}).reduce((a,x)=>a+x.length,0);
 res.json({total:us.length,today:us.filter(u=>u.seen&&Date.now()-u.seen<864e5).length,week:us.filter(u=>u.seen&&Date.now()-u.seen<6048e5).length,daily:days.map(d=>us.reduce((a,u)=>a+(u.data?.days?.[d]?.length||0),0)),
 ...(admins.includes(req.user.role)?{list:us.sort((a,b)=>(b.seen||0)-(a.seen||0)).slice(0,50).map(u=>({username:u.username,seen:u.seen,words:count(u)}))}:{})})});

// AI conversation partner (Gemini). The key stays on the server.
const used=new Map();
app.post('/api/ai',auth('learner'),async(req,res)=>{const {GEMINI_API_KEY:key,GEMINI_MODEL:model='gemini-3.5-flash-lite',GEMINI_BASE:base='https://generativelanguage.googleapis.com',AI_DAILY_LIMIT:limit=60}=process.env;
 if(!key)fail(503,'The AI partner is not set up yet.');
 const id=req.user.id+new Date().toDateString(),n=used.get(id)||0;if(n>=+limit)fail(429,'You reached today’s AI limit. Please try again tomorrow.');
 const msgs=Array.isArray(req.body.messages)?req.body.messages.slice(-12):[];if(!msgs.length)fail(400,'Say something first');
 const level=[1,2,3,4,5,6].includes(+req.body.level)?+req.body.level:2,topic=String(req.body.topic||'Free talk').slice(0,80),words=String(req.body.words||'').slice(0,300);
 const system=`You are a warm, patient Chinese speaking partner for a shy learner at about HSK ${level}. Topic: ${topic}. Words to practise if natural: ${words}. Reply in short simplified Chinese (1 to 3 sentences) and end with one easy question. If the learner makes a mistake or uses English, add one last line starting with "Tip:" that gives a more natural way to say it, explained briefly in English. No pinyin, no markdown. Stay with language practice and give no medical advice.`;
 const guessing=`You play a Chinese word-guessing game with a learner at about HSK ${level}. They describe a hidden word in Chinese. Guess it: reply in simplified Chinese with your best guess (我猜是「…」) and, if unsure, one short helpful question. No pinyin, no markdown.`;
 const r=await fetch(`${base}/v1beta/models/${model}:generateContent`,{method:'POST',headers:{'Content-Type':'application/json','x-goog-api-key':key},body:JSON.stringify({system_instruction:{parts:[{text:req.body.mode=='guess'?guessing:system}]},contents:msgs.map(m=>({role:m.me?'user':'model',parts:[{text:String(m.text).slice(0,500)}]}))}),signal:AbortSignal.timeout(20000)});
 if(!r.ok){console.error('Gemini',r.status);fail(502,r.status==429?'The free AI limit is busy. Please try again in a minute.':'The AI partner could not answer. Please try again.')}
 const reply=(await r.json()).candidates?.[0]?.content?.parts?.map(p=>p.text||'').join('').trim();if(!reply)fail(502,'The AI partner could not answer. Please try again.');
 used.set(id,n+1);res.json({reply,left:+limit-n-1})});
// Natural speech for AI calls (Gemini TTS)
const spoken=new Map();
app.post('/api/tts',auth('learner'),async(req,res)=>{const {GEMINI_API_KEY:key,GEMINI_TTS_MODEL:model='gemini-3.8-flash-lite-tts',GEMINI_VOICE:voice='Sulafat',GEMINI_BASE:base='https://generativelanguage.googleapis.com',AI_DAILY_LIMIT:limit=60}=process.env;
 if(!key)fail(503,'The AI voice is not set up yet.');
 const text=String(req.body.text||'').trim().slice(0,300);if(!text)fail(400,'Nothing to say');
 const id=req.user.id+new Date().toDateString(),n=spoken.get(id)||0;if(n>=+limit)fail(429,'You reached today’s AI voice limit.');
 const r=await fetch(`${base}/v1beta/models/${model}:generateContent`,{method:'POST',headers:{'Content-Type':'application/json','x-goog-api-key':key},body:JSON.stringify({contents:[{role:'user',parts:[{text,speech_metadata:{style:'warm, friendly and relaxed, speaking a little slowly'}}]}],generationConfig:{responseModalities:['AUDIO'],speechConfig:{voiceConfig:{voice}}}}),signal:AbortSignal.timeout(20000)});
 if(!r.ok){console.error('Gemini TTS',r.status);fail(502,'The AI voice is not available right now.')}
 const audio=(await r.json()).candidates?.[0]?.content?.parts?.[0]?.inlineData?.data;if(!audio)fail(502,'The AI voice is not available right now.');
 spoken.set(id,n+1);res.json({audio})});
app.use((e,req,res,next)=>{const c=e.code==11000?400:e.status||(e.name=='CastError'?400:500);if(c==500)console.error(e);res.status(c).json({error:e.code==11000?'That already exists':c==500?'Server error':e.message})});
(async()=>{await mongoose.connect(MONGODB_URI);await Promise.all([User.init(),Word.init()]);
 if(!await Word.estimatedDocumentCount())await Word.insertMany(require('./hsk.json'));
 const extra=require('./extra.json');
 await Word.bulkWrite(extra.map(w=>({updateOne:{filter:{s:w.s},update:{$setOnInsert:w},upsert:true}})));
 await Word.bulkWrite(extra.map(w=>({updateOne:{filter:{s:w.s,zh:''},update:{en:w.en,zh:w.zh}}})));
 await Word.bulkWrite(require('./hsk.json').filter(w=>w.zh).map(w=>({updateOne:{filter:{s:w.s,zh:''},update:{zh:w.zh}}})));
 if(OWNER_EMAIL&&OWNER_PASSWORD&&OWNER_USERNAME&&!await User.exists({role:'owner'}))await create({name:'Owner',username:OWNER_USERNAME,email:OWNER_EMAIL,password:OWNER_PASSWORD},'owner');
 app.listen(PORT,()=>console.log('Running on '+PORT))})();
