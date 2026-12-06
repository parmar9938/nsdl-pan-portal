// Node.js starter backend. Install dependencies and configure .env before use.
require('dotenv').config();
const express=require('express'),crypto=require('crypto'),bcrypt=require('bcryptjs'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),Razorpay=require('razorpay');
const app=express();app.use(helmet({contentSecurityPolicy:false}));app.use(express.json({limit:'20kb'}));app.use(express.static('.'));
app.use('/api',rateLimit({windowMs:15*60*1000,max:50}));
const plans={'Retailer':99,'Distributor':199,'Super Distributor':299};
const users=new Map(),orders=new Map(); // Replace with encrypted, persistent database before production.
const razorpay=process.env.RAZORPAY_KEY_ID&&process.env.RAZORPAY_KEY_SECRET?new Razorpay({key_id:process.env.RAZORPAY_KEY_ID,key_secret:process.env.RAZORPAY_KEY_SECRET}):null;
app.post('/api/register',async(req,res)=>{
 try{
  const {name,mobile,email,password,plan,amount,aadhaarLast4,panMasked}=req.body;
  if(!name||!email||!password||password.length<8||!/^[6-9]\d{9}$/.test(mobile)||!plans[plan]||plans[plan]!==Number(amount)||!/^\d{4}$/.test(aadhaarLast4)||!/^[A-Z]{2}\*{5}[A-Z0-9]{2}$/.test(panMasked))return res.status(400).json({error:'Invalid registration details'});
  const registrationId=crypto.randomUUID();users.set(registrationId,{registrationId,name,mobile,email,passwordHash:await bcrypt.hash(password,12),plan,amount:Number(amount),aadhaarLast4,panMasked,status:'PENDING',createdAt:new Date().toISOString()});
  res.json({registrationId,status:'PENDING'});
 }catch(e){res.status(500).json({error:'Registration failed'});}
});
app.post('/api/create-order',async(req,res)=>{
 try{
  if(!razorpay)return res.status(503).json({error:'Razorpay keys not configured'});
  const {registrationId,amount}=req.body,u=users.get(registrationId);
  if(!u||u.status==='ACTIVE'||u.amount!==Number(amount))return res.status(400).json({error:'Invalid registration or amount'});
  const order=await razorpay.orders.create({amount:u.amount*100,currency:'INR',receipt:registrationId,notes:{registrationId,plan:u.plan}});
  orders.set(order.id,registrationId);res.json({orderId:order.id,amount:order.amount,keyId:process.env.RAZORPAY_KEY_ID});
 }catch(e){res.status(500).json({error:'Could not create payment order'});}
});
app.post('/api/verify-payment',async(req,res)=>{
 try{
  const {razorpay_order_id,razorpay_payment_id,razorpay_signature,registrationId}=req.body;
  if(!razorpay||orders.get(razorpay_order_id)!==registrationId)return res.status(400).json({activated:false});
  const expected=crypto.createHmac('sha256',process.env.RAZORPAY_KEY_SECRET).update(razorpay_order_id+'|'+razorpay_payment_id).digest('hex');
  const a=Buffer.from(expected),b=Buffer.from(razorpay_signature||'');
  if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return res.status(400).json({activated:false});
  const payment=await razorpay.payments.fetch(razorpay_payment_id),u=users.get(registrationId);
  if(!u||payment.status!=='captured'||payment.order_id!==razorpay_order_id||payment.amount!==u.amount*100)return res.status(400).json({activated:false});
  u.status='ACTIVE';u.paymentId=razorpay_payment_id;u.activatedAt=new Date().toISOString();
  res.json({activated:true,status:u.status});
 }catch(e){res.status(500).json({activated:false});}
});
app.get('/api/health',(req,res)=>res.json({ok:true}));
const port=process.env.PORT||3000;app.listen(port,()=>console.log(`Portal running on http://localhost:${port}`));
