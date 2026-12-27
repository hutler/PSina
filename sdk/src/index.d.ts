import type {KeyObject} from 'node:crypto';
import type {IncomingMessage,ServerResponse} from 'node:http';
import type {DatabaseSync} from 'node:sqlite';
import type {Buffer} from 'node:buffer';

type PEM=string|Buffer;
type MaybeAsync<T>=T|Promise<T>;
export type Operation='article.read'|'file.upload'|'file.read'|'share.create'|'share.revoke';
export interface Manifest {
  readonly schema_major:1;
  readonly service_type:string;
  readonly revision:number;
  readonly capabilities:{
    readonly login:'oidc';
    readonly permissions?:readonly Operation[];
    readonly activity?:readonly ('article.updated'|'share.created'|'share.revoked'|'share.expired')[];
    readonly widgets?:readonly 'recent-items'[];
  };
}
export type Envelope=Readonly<{publisher_id:string;public_key:string;manifest:string;signature:string}>;
export function validateManifest(bytes:Uint8Array):Manifest;
export function signManifest(bytes:Uint8Array,options:{publisherId:string;privateKey:KeyObject}):Envelope;
export function verifyManifest(envelope:Envelope,pin:{publisherId:string;publicKey:string}):Manifest;

interface Site {studio:string;installation:string;origin:string;ip:string}
export interface Probe {
  target:Readonly<Site & {product:string;revision:number;redirect_uri:string;logout_uri:string;
    tls_fingerprint:string;adapter_fingerprint:string|null}>;
  handle(req:IncomingMessage,res:ServerResponse):Promise<void>;
  close():void;
}
export function createProbe(options:Site & {manifest:Manifest;cert:PEM;adapterCert?:PEM;secret:Uint8Array}):Probe;

interface Claims {iss:string;aud:string|string[];sub:string;sid:string;iat:number;exp:number}
export interface IdClaims extends Claims {
  azp:string;nbf:number;nonce:string;acr:'urn:psina:mfa';amr:string[];auth_time:number;
}
export interface LogoutClaims extends Claims {
  jti:string;duplicate:boolean;events:Record<string,Record<string,never>>;
}
export type Attempt=Readonly<{url:string;state:string;nonce:string;verifier:string}>;
export interface Client {
  start():Promise<Attempt>;
  finish(attempt:Attempt,callbackUrl:string|URL):Promise<{claims:IdClaims;idToken:string;accessToken:string}>;
  userinfo(token:string):Promise<{sub:string}>;
  verifyId(jwt:string,nonce:string):Promise<IdClaims>;
  verifyLogout(jwt:string):Promise<LogoutClaims>;
  revoke(token:string):Promise<void>;
}
export function createClient(options:{
  issuer:string;clientId:string;clientSecret:string;redirectUri:string;ca?:PEM
}):Promise<Client>;

interface TLS {cert:PEM;key:PEM;ca:PEM}
export interface Target {
  principal_id:string;local_id:string;project_id:string;object_type:string;object_id:string;operation:Operation;
}
export interface Assignment extends Target {
  request_id:string;version:number;local_project:string;local_role:string;expires_at:string;
}
export interface AccessState {
  installation:string;project:string;generation:number;sequence:number;pendingAck:boolean;
  reconcile:boolean;assignments:Assignment[];
}
export interface Access {
  probe():Promise<{ok:true}>;
  prove(input:{id:string;local_id:string;challenge:string}):Promise<{ok:true;id:string}>;
  activate(input:{id:string;local_id:string;receipt_id:string}):
    Promise<{ok:true;id:string;local_id:string;receipt_id:string;link_id:string}>;
  sync():Promise<AccessState>;
  state():AccessState;
  check(input:Target & {access_token:string}):Promise<boolean>;
  close():void;
}
export function createAccess(options:TLS & {
  origin:string;file:string;installation:string;project:string;
  accepts(row:Readonly<Assignment>):boolean;
  authorize(row:Readonly<Assignment>):boolean;
}):Access;

export type Card=Readonly<{id:string;title:string}>;
export function createCards(options:{
  template:'recent-items';check(person:string,item:Card,operation:'read'|'open'):MaybeAsync<boolean>
}):{
  list(person:string,items:readonly Card[]):Promise<readonly Card[]>;
  open(person:string,item:Card):Promise<Card|null>;
};

export type Binding=Readonly<{
  studio:string;installation:string;project:string;source:'wiki'|'files'|'potask'|'lode'|'smelter'|'shnir';
}>;
type LegacyObject='share'|'task'|'revision'|'build'|'summary';
type LegacyEvent={[T in LegacyObject]:{object_type:T;kind:`${T}.${'created'|'updated'|'deleted'|'revoked'}`}}[LegacyObject];
export type ActivityEvent=Readonly<{
  schema_major:1;event_id:string;installation_id:string;project_id:string;stream_id:string;
  sequence:number;object_id:string;object_version:number;occurred_at:string;
} & (LegacyEvent|{object_type:'article';kind:'article.updated'|'article.deleted'})>;
export function validateBinding(input:unknown):Binding;
export function validateEvent(event:unknown,binding:Binding):ActivityEvent;
type Batch=readonly ActivityEvent[];
interface Position {channel:string;stream:string;sequence:number}
interface Receipt extends Position {reconcile:boolean;conflict:boolean}
interface Snapshot extends Position {rows:{object:string;version:number;gone:0|1;value:string|null}[]}
interface QueueStatus {stream:string|null;sequence:number;pending:number;reconcile:boolean}
interface Maintenance {
  clean():{references:number;queues:number};
  issues(binding:Binding):{reason:string;stamp:number;count:number;previous:string|null;incoming:string|null}[];
}
export interface Journal extends Maintenance {
  accept(binding:Binding,events:Batch):Receipt;
  list(binding:Binding):Batch;
  apply(binding:Binding,snapshot:Snapshot):Receipt;
}
export interface Outbox extends Maintenance {
  commit(binding:Binding,events:Batch,mutate?:(db:DatabaseSync,fresh:Batch)=>void):QueueStatus;
  status(binding:Binding):QueueStatus;
  pending(binding:Binding):ActivityEvent[];
  ack(binding:Binding,receipt:Receipt):QueueStatus;
  flush(binding:Binding,journal:Journal):QueueStatus;
  sync(binding:Binding,journal:Journal):QueueStatus;
  rotate(binding:Binding,stream:string):QueueStatus;
  snapshot(binding:Binding):Snapshot;
  confirmSnapshot(binding:Binding,receipt:Receipt):QueueStatus;
}
export function createJournal(db:DatabaseSync,options?:{now?:()=>number}):Journal;
export function createOutbox(db:DatabaseSync,options?:{now?:()=>number;limit?:number}):Outbox;

interface Query {binding:Binding;person:string;signal:AbortSignal}
interface Resolve extends Query {events:Batch;operation:'read'|'open'}
interface View extends Query {event:ActivityEvent}
export interface ActivityProduct {
  generation?(person:string):string|number;
  resolve(input:Resolve):MaybeAsync<string[]>;
  view(input:View):MaybeAsync<{type:string;[key:string]:unknown}|null>;
}
export function listenSource(options:TLS & {
  feed:{binding:Binding;relay(outbox:Outbox):Promise<unknown>};product:ActivityProduct;outbox:Outbox;
  host:string;port:number;clientFingerprint:string;
}):Promise<{port:number;close():Promise<void>}>;
export function remoteSource(options:TLS & {origin:string;binding:Binding;serverFingerprint:string}):{
  binding:Binding;
  pull(journal:Journal,reset?:boolean):Promise<QueueStatus|null>;
  resolve(input:Resolve & {session:string}):Promise<string[]>;
  view(input:View & {session:string}):Promise<{type:string;[key:string]:unknown}|null>;
  path(event:ActivityEvent):string|null;
  close():void;
};
