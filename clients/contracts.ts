import type { Summary, Peers, RibReply } from "./ansage";
import summary from "../test/contracts/v1/summary.json";
import peers from "../test/contracts/v1/peers.json";
import rib from "../test/contracts/v1/rib.json";

summary.ok satisfies Summary;
peers.ok satisfies Peers;
rib.ok satisfies RibReply;
