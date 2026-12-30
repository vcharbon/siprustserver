/**
 * `siprig-site`, the base image's site for a pack that ships none: the
 * workspace `SIPRIG_WORKSPACE` names applied to the environment (its site
 * port, bind address and public URL), then the whole `@sip/site` over the
 * base's site pack (`base-site-pack.ts`), titled by the
 * pack manifest `SIPRIG_PACK` holds ("siprig" where it names none), its lanes
 * those a campaign run of the pack reads (`base-site-catalog.ts`), its rig
 * path the pack's then the workspace's, the store `DATABASE_URL` names under
 * the store's own binding, and the base's corpus seams (`base-deployment.ts`:
 * a drop is taken, ingested and cut by the base's own entry points), their
 * defaults where no pack is named. A refused lane catalog or preparer leaves
 * the site no lane, said in a line; a refused manifest, an unreachable store
 * or a pending migration fails the server outright.
 */
import { NodeHttpServer, NodeRuntime, NodeServices } from "@effect/platform-node"
import { TicketStates } from "@sip/lab-host"
import {
  Attachments,
  Batches,
  CallHistory,
  Calls,
  CampaignRuns,
  CaseDocuments,
  Client,
  Cuts,
  Jobs,
  Population,
  Refusals,
  Removal,
  Requests,
  RuleHits,
  Runs,
  RunSets,
  RunSummaries,
  SchemaState,
  Sessions,
  Sources,
  StoreBinding,
  Verifications
} from "@sip/store"
import { Api } from "@sip/site/api"
import { AttachmentFile } from "@sip/site/attachment-file"
import { AttachmentReads } from "@sip/site/attachments"
import { BundleAudio } from "@sip/site/bundle-audio"
import { Campaign } from "@sip/site/campaign"
import { CampaignCases } from "@sip/site/campaign-cases"
import { Catalog } from "@sip/site/catalog"
import { Collect } from "@sip/site/collect"
import { Compression } from "@sip/site/compression"
import { ViewerConfig } from "@sip/site/config"
import { Deltas } from "@sip/site/deltas"
import { Handlers } from "@sip/site/handlers"
import { Inbox } from "@sip/site/inbox"
import { Ingest } from "@sip/site/ingest"
import { JobConsole } from "@sip/site/jobs"
import { JobLaunch } from "@sip/site/launch"
import { Links } from "@sip/site/links"
import { LlmsRoute } from "@sip/site/llms-route"
import { McpRoute } from "@sip/site/mcp-route"
import { PcapList } from "@sip/site/pcaps"
import { Reports } from "@sip/site/reports"
import { RequestBuilder } from "@sip/site/requests"
import { routerConfig } from "@sip/site/router-config"
import { RulesCatalog } from "@sip/site/rules"
import { RunText } from "@sip/site/run-text"
import { RunTrace } from "@sip/site/run-trace"
import { RunWindow } from "@sip/site/run-window"
import { ApiSchemaErrors } from "@sip/site/schema-errors"
import { ShellRoutes } from "@sip/site/shell-routes"
import { SitePack } from "@sip/site/site-pack"
import { SourceList } from "@sip/site/sources"
import { StaticRoutes } from "@sip/site/static-routes"
import { TriageCatalog } from "@sip/site/triage"
import { Effect, Layer } from "effect"
import { HttpRouter } from "effect/unstable/http"
import { HttpApiBuilder } from "effect/unstable/httpapi"
import { createServer } from "node:http"
import * as path from "node:path"
import { fileURLToPath } from "node:url"
import { BaseCampaignRuns } from "./base-campaign-runs.ts"
import { BaseDeployment } from "./base-deployment.ts"
import { sitePackOf } from "./base-site-catalog.ts"
import { apply as applyWorkspace } from "./base-workspace.ts"

/** What a session of `/mcp` runs calls with. */
const SESSION_MODULE = fileURLToPath(new URL("./base-session-module.ts", import.meta.url))

const ApiRoutes = HttpApiBuilder.layer(Api, { openapiPath: "/api/openapi.json" }).pipe(
  Layer.provide(Handlers),
  Layer.provide(ApiSchemaErrors.layer)
)

const ServerLayer = Layer.unwrap(
  Effect.gen(function*() {
    const config = yield* ViewerConfig.Service
    yield* Effect.logInfo(`site on ${config.publicUrl} (bound to ${config.bind} port ${config.port}) · config ${config.configPath}`)
    return HttpRouter.serve(
      Layer.mergeAll(ApiRoutes, AttachmentFile.layer, BundleAudio.layer, LlmsRoute, McpRoute.layer([SESSION_MODULE]), ShellRoutes, StaticRoutes, Compression),
      { routerConfig }
    ).pipe(Layer.provide(NodeHttpServer.layer(createServer, { port: config.port, host: config.bind })))
  })
)

/** The store the config names, else `DATABASE_URL`'s, guarded against a pending migration of the store's own binding. */
const DatabaseLayer = Layer.unwrap(
  Effect.gen(function*() {
    const config = yield* ViewerConfig.Service
    const url = config.triage?.database
    return SchemaState.guarded(url === undefined ? Client.layer : Client.layerFromUrl(url)).pipe(Layer.provide(StoreBinding.layer))
  })
)

/** The session tree the run rows name their bundles under: the config's, else its own directory, never opened. */
const SessionsLayer = Layer.unwrap(
  Effect.gen(function*() {
    const config = yield* ViewerConfig.Service
    return Sessions.layer(config.triage?.sessions ?? path.dirname(config.configPath))
  })
)

const StoreLayer = Layer.provideMerge(
  Requests.layer,
  Layer.mergeAll(
    TicketStates.layerUnavailable("this pack states no tracker"),
    StoreBinding.resolver,
    RunSets.layer,
    RunSummaries.layer,
    CaseDocuments.layer,
    Batches.layer,
    Jobs.layer,
    Sources.layer,
    Removal.layer,
    Population.layer,
    Runs.layer,
    Verifications.layer,
    Attachments.layer,
    CampaignRuns.layer,
    Calls.layer,
    CallHistory.layer,
    Refusals.layer,
    RuleHits.layer,
    Cuts.layer
  )
).pipe(Layer.provideMerge(StoreBinding.layer))

const ViewerLayer = Layer.provideMerge(Links.layer, Layer.mergeAll(
  Catalog.layer,
  RunText.layer.pipe(Layer.provide(Layer.mergeAll(TriageCatalog.layer, RunTrace.layer, RunWindow.layer, Reports.layer))),
  RunTrace.layer,
  TriageCatalog.layer,
  Deltas.layer,
  RulesCatalog.layer,
  Ingest.layer,
  RequestBuilder.layer,
  JobLaunch.layer,
  JobConsole.layer,
  SourceList.layer,
  PcapList.layer,
  Inbox.scanner,
  Reports.layer,
  Campaign.layer,
  CampaignCases.layerOf(() => Effect.succeed(undefined)),
  AttachmentReads.layer,
  Collect.layer
)).pipe(Layer.provideMerge(Inbox.layer))

/** The base's site's corpus seams for the pack and workspace the environment names (`base-deployment.ts` `siteSeamsOf`). */
const DeploymentLayer = Layer.unwrap(
  Effect.map(BaseDeployment.servedOf(process.env), (served) => BaseDeployment.siteSeamsOf(served, process.env))
)

/** The base's site pack over the pack's lanes (`base-site-catalog.ts`). */
const PackLayer = Layer.effect(SitePack.Service, sitePackOf(process.env))

const MainLayer = ServerLayer.pipe(
  Layer.provide(ViewerLayer),
  Layer.provide(DeploymentLayer),
  Layer.provide(BaseCampaignRuns.layer),
  Layer.provide(StoreLayer),
  Layer.provide(DatabaseLayer),
  Layer.provide(SessionsLayer),
  Layer.provideMerge(ViewerConfig.layer),
  Layer.provideMerge(PackLayer),
  Layer.provide(NodeServices.layer)
)

applyWorkspace(process.env).pipe(
  Effect.andThen(Layer.launch(MainLayer)),
  Effect.provide(NodeServices.layer),
  NodeRuntime.runMain
)
