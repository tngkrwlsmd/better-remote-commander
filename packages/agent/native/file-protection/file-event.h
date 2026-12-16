/* BRC native file-access decision contract. No command or program-name inputs.
 * The platform resolver must provide a verified object and ancestor deny mask,
 * including path reservations. Unknown scope/identity never becomes an allow. */
#ifndef BRC_FILE_EVENT_H
#define BRC_FILE_EVENT_H
typedef unsigned int brc_u32;
#define BRC_READ 1u
#define BRC_WRITE 2u
#define BRC_CREATE 4u
#define BRC_DELETE 8u
#define BRC_ALL 15u
enum brc_decision { BRC_ALLOW=0, BRC_DENY=1, BRC_UNVERIFIED=2 };
struct brc_access {
 brc_u32 source;
 brc_u32 destination;
 int source_ancestor_mutation;
 int destination_ancestor_mutation;
 int known;
};
struct brc_resolved {
 int scoped;
 int scope_known;
 int source_known;
 int destination_known;
 brc_u32 source_denied;
 brc_u32 destination_denied;
 int source_contains_protected;
 int destination_contains_protected;
};
static inline enum brc_decision brc_decide(struct brc_access a,struct brc_resolved r){
 if(!r.scope_known)return BRC_UNVERIFIED;
 if(!r.scoped)return BRC_ALLOW;
 if(!a.known)return BRC_UNVERIFIED;
 if((a.source&&!r.source_known)||(a.destination&&!r.destination_known))return BRC_UNVERIFIED;
 if((a.source&r.source_denied)||(a.destination&r.destination_denied))return BRC_DENY;
 if((a.source_ancestor_mutation&&r.source_contains_protected)||(a.destination_ancestor_mutation&&r.destination_contains_protected))return BRC_DENY;
 return BRC_ALLOW;
}
static inline struct brc_access brc_event(brc_u32 s,brc_u32 d,int sm,int dm){
 struct brc_access a={s,d,sm,dm,1};return a;
}
static inline struct brc_access brc_unknown(void){
 struct brc_access a={0,0,0,0,0};return a;
}
#endif
