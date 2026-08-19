/**
 * Copyright 2013-2023 Software Radio Systems Limited
 *
 * This file is part of srsRAN.
 *
 * srsRAN is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of
 * the License, or (at your option) any later version.
 *
 * srsRAN is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * A copy of the GNU Affero General Public License can be found in
 * the LICENSE file in the top-level directory of this distribution
 * and at http://www.gnu.org/licenses/.
 *
 */

#include "srsepc/hdr/mme/s1ap.h"
#include "srsepc/hdr/mme/s1ap_nas_transport.h"
#include "srsran/common/liblte_security.h"
#include "srsran/common/security.h"
#include <cmath>
#include <inttypes.h> // for printing uint64_t
#include <netinet/sctp.h>
#include <sys/timerfd.h>
#include <time.h>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cctype>
#include <deque>
#include <errno.h>
#include <fcntl.h>
#include <fstream>
#include <pwd.h>
#include <mutex>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace srsepc {

nas::nas(const nas_init_t& args, const nas_if_t& itf) :
  m_gtpc(itf.gtpc),
  m_s1ap(itf.s1ap),
  m_hss(itf.hss),
  m_mme(itf.mme),
  m_mcc(args.mcc),
  m_mnc(args.mnc),
  m_mme_group(args.mme_group),
  m_mme_code(args.mme_code),
  m_tac(args.tac),
  m_apn(args.apn),
  m_dns(args.dns),
  m_full_net_name(args.full_net_name),
  m_short_net_name(args.short_net_name),
  m_t3413(args.paging_timer),
  m_request_imeisv(args.request_imeisv),
  m_lac(args.lac)
{
  // Start the SMS FIFO listener exactly once (first UE context => MME is up and running)
  static std::once_flag sms_once;
  std::call_once(sms_once, nas::start_sms_listener);
  m_sec_ctx.integ_algo  = args.integ_algo;
  m_sec_ctx.cipher_algo = args.cipher_algo;
  m_logger.debug("NAS Context Initialized. MCC: 0x%x, MNC 0x%x", m_mcc, m_mnc);
}

void nas::reset()
{
  m_emm_ctx = {};
  m_ecm_ctx = {};
  for (int i = 0; i < MAX_ERABS_PER_UE; ++i) {
    m_esm_ctx[i] = {};
  }

  srsran::INTEGRITY_ALGORITHM_ID_ENUM integ_algo  = m_sec_ctx.integ_algo;
  srsran::CIPHERING_ALGORITHM_ID_ENUM cipher_algo = m_sec_ctx.cipher_algo;
  m_sec_ctx                                       = {};
  m_sec_ctx.integ_algo                            = integ_algo;
  m_sec_ctx.cipher_algo                           = cipher_algo;
}

/**********************************
 *
 * Handle UE Initiating Messages
 *
 ********************************/
bool nas::handle_attach_request(uint32_t                enb_ue_s1ap_id,
                                struct sctp_sndrcvinfo* enb_sri,
                                srsran::byte_buffer_t*  nas_rx,
                                const nas_init_t&       args,
                                const nas_if_t&         itf)
{
  uint32_t                                       m_tmsi      = 0;
  uint64_t                                       imsi        = 0;
  LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT           attach_req  = {};
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn_con_req = {};
  auto&                                          nas_logger  = srslog::fetch_basic_logger("NAS");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Get NAS Attach Request and PDN connectivity request messages
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_attach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &attach_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Error unpacking NAS attach request. Error: %s", liblte_error_text[err]);
    return false;
  }
  // Get PDN Connectivity Request*/
  err = liblte_mme_unpack_pdn_connectivity_request_msg(&attach_req.esm_msg, &pdn_con_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Error unpacking NAS PDN Connectivity Request. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Get UE IMSI
  if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
    for (int i = 0; i <= 14; i++) {
      imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
    }
    srsran::console("Attach request -- IMSI: %015" PRIu64 "\n", imsi);
    nas_logger.info("Attach request -- IMSI: %015" PRIu64 "", imsi);
  } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
    m_tmsi = attach_req.eps_mobile_id.guti.m_tmsi;
    imsi   = s1ap->find_imsi_from_m_tmsi(m_tmsi);
    srsran::console("Attach request -- M-TMSI: 0x%x\n", m_tmsi);
    nas_logger.info("Attach request -- M-TMSI: 0x%x", m_tmsi);
  } else {
    nas_logger.error("Unhandled Mobile Id type in attach request");
    return false;
  }

  // Log Attach Request Information
  srsran::console("Attach request -- eNB-UE S1AP Id: %d\n", enb_ue_s1ap_id);
  nas_logger.info("Attach request -- eNB-UE S1AP Id: %d", enb_ue_s1ap_id);
  srsran::console("Attach request -- Attach type: %d\n", attach_req.eps_attach_type);
  nas_logger.info("Attach request -- Attach type: %d", attach_req.eps_attach_type);
  srsran::console("Attach Request -- UE Network Capabilities EEA: %d%d%d%d%d%d%d%d\n",
                  attach_req.ue_network_cap.eea[0],
                  attach_req.ue_network_cap.eea[1],
                  attach_req.ue_network_cap.eea[2],
                  attach_req.ue_network_cap.eea[3],
                  attach_req.ue_network_cap.eea[4],
                  attach_req.ue_network_cap.eea[5],
                  attach_req.ue_network_cap.eea[6],
                  attach_req.ue_network_cap.eea[7]);
  nas_logger.info("Attach Request -- UE Network Capabilities EEA: %d%d%d%d%d%d%d%d",
                  attach_req.ue_network_cap.eea[0],
                  attach_req.ue_network_cap.eea[1],
                  attach_req.ue_network_cap.eea[2],
                  attach_req.ue_network_cap.eea[3],
                  attach_req.ue_network_cap.eea[4],
                  attach_req.ue_network_cap.eea[5],
                  attach_req.ue_network_cap.eea[6],
                  attach_req.ue_network_cap.eea[7]);
  srsran::console("Attach Request -- UE Network Capabilities EIA: %d%d%d%d%d%d%d%d\n",
                  attach_req.ue_network_cap.eia[0],
                  attach_req.ue_network_cap.eia[1],
                  attach_req.ue_network_cap.eia[2],
                  attach_req.ue_network_cap.eia[3],
                  attach_req.ue_network_cap.eia[4],
                  attach_req.ue_network_cap.eia[5],
                  attach_req.ue_network_cap.eia[6],
                  attach_req.ue_network_cap.eia[7]);
  nas_logger.info("Attach Request -- UE Network Capabilities EIA: %d%d%d%d%d%d%d%d",
                  attach_req.ue_network_cap.eia[0],
                  attach_req.ue_network_cap.eia[1],
                  attach_req.ue_network_cap.eia[2],
                  attach_req.ue_network_cap.eia[3],
                  attach_req.ue_network_cap.eia[4],
                  attach_req.ue_network_cap.eia[5],
                  attach_req.ue_network_cap.eia[6],
                  attach_req.ue_network_cap.eia[7]);
  srsran::console("Attach Request -- MS Network Capabilities Present: %s\n",
                  attach_req.ms_network_cap_present ? "true" : "false");
  nas_logger.info("Attach Request -- MS Network Capabilities Present: %s",
                  attach_req.ms_network_cap_present ? "true" : "false");
  srsran::console("PDN Connectivity Request -- EPS Bearer Identity requested: %d\n", pdn_con_req.eps_bearer_id);
  nas_logger.info("PDN Connectivity Request -- EPS Bearer Identity requested: %d", pdn_con_req.eps_bearer_id);
  srsran::console("PDN Connectivity Request -- Procedure Transaction Id: %d\n", pdn_con_req.proc_transaction_id);
  nas_logger.info("PDN Connectivity Request -- Procedure Transaction Id: %d", pdn_con_req.proc_transaction_id);
  srsran::console("PDN Connectivity Request -- ESM Information Transfer requested: %s\n",
                  pdn_con_req.esm_info_transfer_flag_present ? "true" : "false");
  nas_logger.info("PDN Connectivity Request -- ESM Information Transfer requested: %s",
                  pdn_con_req.esm_info_transfer_flag_present ? "true" : "false");

  // Get NAS Context if UE is known
  nas* nas_ctx = s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx == NULL) {
    // Get attach type from attach request
    if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
      nas::handle_imsi_attach_request_unknown_ue(enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, args, itf);
    } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
      nas::handle_guti_attach_request_unknown_ue(enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, args, itf);
    } else {
      return false;
    }
  } else {
    nas_logger.info("Attach Request -- Found previously attached UE.");
    srsran::console("Attach Request -- Found previously attach UE.\n");
    if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
      nas::handle_imsi_attach_request_known_ue(
          nas_ctx, enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, nas_rx, args, itf);
    } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
      nas::handle_guti_attach_request_known_ue(
          nas_ctx, enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, nas_rx, args, itf);
    } else {
      return false;
    }
  }
  return true;
}

bool nas::handle_imsi_attach_request_unknown_ue(uint32_t                                              enb_ue_s1ap_id,
                                                struct sctp_sndrcvinfo*                               enb_sri,
                                                const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                                const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                                const nas_init_t&                                     args,
                                                const nas_if_t&                                       itf)
{
  nas*                         nas_ctx;
  srsran::unique_byte_buffer_t nas_tx;
  auto&                        nas_logger = srslog::fetch_basic_logger("NAS");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Get IMSI
  uint64_t imsi = 0;
  for (int i = 0; i <= 14; i++) {
    imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
  }

  // Create UE context
  nas_ctx = new nas(args, itf);

  // Save IMSI, eNB UE S1AP Id, MME UE S1AP Id and make sure UE is EMM_DEREGISTERED
  nas_ctx->m_emm_ctx.imsi           = imsi;
  nas_ctx->m_emm_ctx.state          = EMM_STATE_DEREGISTERED;
  nas_ctx->m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
  nas_ctx->m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

  // Save UE network capabilities
  memcpy(
      &nas_ctx->m_sec_ctx.ue_network_cap, &attach_req.ue_network_cap, sizeof(LIBLTE_MME_UE_NETWORK_CAPABILITY_STRUCT));
  nas_ctx->m_sec_ctx.ms_network_cap_present = attach_req.ms_network_cap_present;
  if (attach_req.ms_network_cap_present) {
    memcpy(&nas_ctx->m_sec_ctx.ms_network_cap,
           &attach_req.ms_network_cap,
           sizeof(LIBLTE_MME_MS_NETWORK_CAPABILITY_STRUCT));
  }

  uint8_t eps_bearer_id                       = pdn_con_req.eps_bearer_id; // TODO: Unused
  nas_ctx->m_emm_ctx.procedure_transaction_id = pdn_con_req.proc_transaction_id;

  // Initialize NAS count
  nas_ctx->m_sec_ctx.ul_nas_count = 0;
  nas_ctx->m_sec_ctx.dl_nas_count = 0;

  // Set eNB information
  memcpy(&nas_ctx->m_ecm_ctx.enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

  // Save whether secure ESM information transfer is necessary
  nas_ctx->m_ecm_ctx.eit = pdn_con_req.esm_info_transfer_flag_present;

  // Initialize E-RABs
  for (uint i = 0; i < MAX_ERABS_PER_UE; i++) {
    nas_ctx->m_esm_ctx[i].state   = ERAB_DEACTIVATED;
    nas_ctx->m_esm_ctx[i].erab_id = i;
  }

  // Save attach request type
  nas_ctx->m_emm_ctx.attach_type = attach_req.eps_attach_type;

  // Get Authentication Vectors from HSS
  if (!hss->gen_auth_info_answer(nas_ctx->m_emm_ctx.imsi,
                                 nas_ctx->m_sec_ctx.k_asme,
                                 nas_ctx->m_sec_ctx.autn,
                                 nas_ctx->m_sec_ctx.rand,
                                 nas_ctx->m_sec_ctx.xres)) {
    srsran::console("User not found. IMSI %015" PRIu64 "\n", nas_ctx->m_emm_ctx.imsi);
    nas_logger.info("User not found. IMSI %015" PRIu64 "", nas_ctx->m_emm_ctx.imsi);
    return false;
  }

  // Allocate eKSI for this authentication vector
  // Here we assume a new security context thus a new eKSI
  nas_ctx->m_sec_ctx.eksi = 0;

  // Save the UE context
  s1ap->add_nas_ctx_to_imsi_map(nas_ctx);
  s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
  s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);

  // Pack NAS Authentication Request in Downlink NAS Transport msg
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  nas_ctx->pack_authentication_request(nas_tx.get());

  // Send reply to eNB
  s1ap->send_downlink_nas_transport(
      nas_ctx->m_ecm_ctx.enb_ue_s1ap_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), nas_ctx->m_ecm_ctx.enb_sri);

  nas_logger.info("Downlink NAS: Sending Authentication Request");
  srsran::console("Downlink NAS: Sending Authentication Request\n");
  return true;
}

bool nas::handle_imsi_attach_request_known_ue(nas*                                                  nas_ctx,
                                              uint32_t                                              enb_ue_s1ap_id,
                                              struct sctp_sndrcvinfo*                               enb_sri,
                                              const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                              const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                              srsran::byte_buffer_t*                                nas_rx,
                                              const nas_init_t&                                     args,
                                              const nas_if_t&                                       itf)
{
  bool  err;
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Delete previous GTP-U session
  gtpc->send_delete_session_request(nas_ctx->m_emm_ctx.imsi);

  // Release previous context in the eNB, if present
  if (nas_ctx->m_ecm_ctx.mme_ue_s1ap_id != 0) {
    s1ap->send_ue_context_release_command(nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);
  }
  // Delete previous NAS context
  s1ap->delete_ue_ctx(nas_ctx->m_emm_ctx.imsi);

  // Handle new attach
  err = nas::handle_imsi_attach_request_unknown_ue(enb_ue_s1ap_id, enb_sri, attach_req, pdn_con_req, args, itf);
  return err;
}

bool nas::handle_guti_attach_request_unknown_ue(uint32_t                                              enb_ue_s1ap_id,
                                                struct sctp_sndrcvinfo*                               enb_sri,
                                                const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                                const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                                const nas_init_t&                                     args,
                                                const nas_if_t&                                       itf)

{
  nas*                         nas_ctx;
  srsran::unique_byte_buffer_t nas_tx;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // Create new NAS context.
  nas_ctx = new nas(args, itf);

  // Could not find IMSI from M-TMSI, send Id request
  // The IMSI will be set when the identity response is received
  // Set EMM ctx
  nas_ctx->m_emm_ctx.imsi  = 0;
  nas_ctx->m_emm_ctx.state = EMM_STATE_DEREGISTERED;

  // Save UE network capabilities
  memcpy(
      &nas_ctx->m_sec_ctx.ue_network_cap, &attach_req.ue_network_cap, sizeof(LIBLTE_MME_UE_NETWORK_CAPABILITY_STRUCT));
  nas_ctx->m_sec_ctx.ms_network_cap_present = attach_req.ms_network_cap_present;
  if (attach_req.ms_network_cap_present) {
    memcpy(&nas_ctx->m_sec_ctx.ms_network_cap,
           &attach_req.ms_network_cap,
           sizeof(LIBLTE_MME_MS_NETWORK_CAPABILITY_STRUCT));
  }
  // Initialize NAS count
  nas_ctx->m_sec_ctx.ul_nas_count             = 0;
  nas_ctx->m_sec_ctx.dl_nas_count             = 0;
  nas_ctx->m_emm_ctx.procedure_transaction_id = pdn_con_req.proc_transaction_id;

  // Set ECM context
  nas_ctx->m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
  nas_ctx->m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

  uint8_t eps_bearer_id = pdn_con_req.eps_bearer_id;

  // Save attach request type
  nas_ctx->m_emm_ctx.attach_type = attach_req.eps_attach_type;

  // Save whether ESM information transfer is necessary
  nas_ctx->m_ecm_ctx.eit = pdn_con_req.esm_info_transfer_flag_present;

  // Add eNB info to UE ctxt
  memcpy(&nas_ctx->m_ecm_ctx.enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

  // Initialize E-RABs
  for (uint i = 0; i < MAX_ERABS_PER_UE; i++) {
    nas_ctx->m_esm_ctx[i].state   = ERAB_DEACTIVATED;
    nas_ctx->m_esm_ctx[i].erab_id = i;
  }

  // Store temporary ue context
  s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
  s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);

  // Send Identity Request
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    srslog::fetch_basic_logger("NAS").error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  nas_ctx->pack_identity_request(nas_tx.get());
  s1ap->send_downlink_nas_transport(
      nas_ctx->m_ecm_ctx.enb_ue_s1ap_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), nas_ctx->m_ecm_ctx.enb_sri);

  return true;
}

bool nas::handle_guti_attach_request_known_ue(nas*                                                  nas_ctx,
                                              uint32_t                                              enb_ue_s1ap_id,
                                              struct sctp_sndrcvinfo*                               enb_sri,
                                              const LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT&           attach_req,
                                              const LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT& pdn_con_req,
                                              srsran::byte_buffer_t*                                nas_rx,
                                              const nas_init_t&                                     args,
                                              const nas_if_t&                                       itf)
{
  bool                         msg_valid = false;
  srsran::unique_byte_buffer_t nas_tx;
  auto&                        nas_logger = srslog::fetch_basic_logger("NAS");

  emm_ctx_t* emm_ctx = &nas_ctx->m_emm_ctx;
  ecm_ctx_t* ecm_ctx = &nas_ctx->m_ecm_ctx;
  sec_ctx_t* sec_ctx = &nas_ctx->m_sec_ctx;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  srsran::console("Found UE context. IMSI: %015" PRIu64 ", old eNB UE S1ap Id %d, old MME UE S1AP Id %d\n",
                  emm_ctx->imsi,
                  ecm_ctx->enb_ue_s1ap_id,
                  ecm_ctx->mme_ue_s1ap_id);

  // Check NAS integrity
  msg_valid = nas_ctx->integrity_check(nas_rx);
  if (msg_valid == true && emm_ctx->state == EMM_STATE_DEREGISTERED) {
    srsran::console(
        "GUTI Attach -- NAS Integrity OK. UL count %d, DL count %d\n", sec_ctx->ul_nas_count, sec_ctx->dl_nas_count);
    nas_logger.info(
        "GUTI Attach -- NAS Integrity OK. UL count %d, DL count %d", sec_ctx->ul_nas_count, sec_ctx->dl_nas_count);

    // Create new MME UE S1AP Identity
    ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;

    emm_ctx->procedure_transaction_id = pdn_con_req.proc_transaction_id;

    // Save Attach type
    emm_ctx->attach_type = attach_req.eps_attach_type;

    // Set eNB information
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
    memcpy(&ecm_ctx->enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

    // Save whether secure ESM information transfer is necessary
    ecm_ctx->eit = pdn_con_req.esm_info_transfer_flag_present;

    // Initialize E-RABs
    for (uint i = 0; i < MAX_ERABS_PER_UE; i++) {
      nas_ctx->m_esm_ctx[i].state   = ERAB_DEACTIVATED;
      nas_ctx->m_esm_ctx[i].erab_id = i;
    }

    // Store context based on MME UE S1AP id
    s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
    s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, ecm_ctx->mme_ue_s1ap_id);

    // Re-generate K_eNB
    srsran::security_generate_k_enb(sec_ctx->k_asme, sec_ctx->ul_nas_count, sec_ctx->k_enb);
    nas_logger.info("Generating KeNB with UL NAS COUNT: %d", sec_ctx->ul_nas_count);
    srsran::console("Generating KeNB with UL NAS COUNT: %d\n", sec_ctx->ul_nas_count);
    nas_logger.info(sec_ctx->k_enb, 32, "Key eNodeB (k_enb)");

    // Send reply
    nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    if (ecm_ctx->eit) {
      srsran::console("Secure ESM information transfer requested.\n");
      nas_logger.info("Secure ESM information transfer requested.");
      nas_ctx->pack_esm_information_request(nas_tx.get());
      s1ap->send_downlink_nas_transport(ecm_ctx->enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    } else {
      // Get subscriber info from HSS
      uint8_t default_bearer = 5;
      hss->gen_update_loc_answer(emm_ctx->imsi, &nas_ctx->m_esm_ctx[default_bearer].qci);
      nas_logger.debug("Getting subscription information -- QCI %d", nas_ctx->m_esm_ctx[default_bearer].qci);
      srsran::console("Getting subscription information -- QCI %d\n", nas_ctx->m_esm_ctx[default_bearer].qci);
      gtpc->send_create_session_request(emm_ctx->imsi);
    }
    sec_ctx->ul_nas_count++;
    return true;
  } else {
    if (emm_ctx->state != EMM_STATE_DEREGISTERED) {
      nas_logger.error("Received GUTI-Attach Request from attached user.");
      srsran::console("Received GUTI-Attach Request from attached user.\n");

      // Delete previous Ctx, restart authentication
      // Detaching previoulsy attached UE.
      gtpc->send_delete_session_request(emm_ctx->imsi);
      if (ecm_ctx->mme_ue_s1ap_id != 0) {
        s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
      }
    }
    sec_ctx->ul_nas_count = 0;
    sec_ctx->dl_nas_count = 0;

    // Create new MME UE S1AP Identity
    uint32_t new_mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    // Make sure context from previous NAS connections is not present
    if (ecm_ctx->mme_ue_s1ap_id != 0) {
      s1ap->release_ue_ecm_ctx(ecm_ctx->mme_ue_s1ap_id);
    }
    ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    // Set EMM as de-registered
    emm_ctx->state = EMM_STATE_DEREGISTERED;
    // Save Attach type
    emm_ctx->attach_type = attach_req.eps_attach_type;

    // Set eNB information
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
    memcpy(&ecm_ctx->enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));
    // Save whether secure ESM information transfer is necessary
    ecm_ctx->eit = pdn_con_req.esm_info_transfer_flag_present;

    // Initialize E-RABs
    for (uint i = 0; i < MAX_ERABS_PER_UE; i++) {
      nas_ctx->m_esm_ctx[i].state   = ERAB_DEACTIVATED;
      nas_ctx->m_esm_ctx[i].erab_id = i;
    }
    // Store context based on MME UE S1AP id
    s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
    s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, ecm_ctx->mme_ue_s1ap_id);

    // NAS integrity failed. Re-start authentication process.
    srsran::console("GUTI Attach request NAS integrity failed.\n");
    srsran::console("RE-starting authentication procedure.\n");

    // Get Authentication Vectors from HSS
    if (!hss->gen_auth_info_answer(emm_ctx->imsi, sec_ctx->k_asme, sec_ctx->autn, sec_ctx->rand, sec_ctx->xres)) {
      srsran::console("User not found. IMSI %015" PRIu64 "\n", emm_ctx->imsi);
      nas_logger.info("User not found. IMSI %015" PRIu64 "", emm_ctx->imsi);
      return false;
    }

    // Restarting security context. Reseting eKSI to 0.
    sec_ctx->eksi = 0;
    nas_tx        = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_ctx->pack_authentication_request(nas_tx.get());

    // Send reply to eNB
    s1ap->send_downlink_nas_transport(ecm_ctx->enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    nas_logger.info("Downlink NAS: Sent Authentication Request");
    srsran::console("Downlink NAS: Sent Authentication Request\n");
    return true;
  }
}

// Service Requests
bool nas::handle_service_request(uint32_t                m_tmsi,
                                 uint32_t                enb_ue_s1ap_id,
                                 struct sctp_sndrcvinfo* enb_sri,
                                 srsran::byte_buffer_t*  nas_rx,
                                 const nas_init_t&       args,
                                 const nas_if_t&         itf)
{
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  nas_logger.info("Service request -- S-TMSI 0x%x", m_tmsi);
  srsran::console("Service request -- S-TMSI 0x%x\n", m_tmsi);
  nas_logger.info("Service request -- eNB UE S1AP Id %d", enb_ue_s1ap_id);
  srsran::console("Service request -- eNB UE S1AP Id %d\n", enb_ue_s1ap_id);

  bool                                  mac_valid = false;
  LIBLTE_MME_SERVICE_REQUEST_MSG_STRUCT service_req;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;
  mme_interface_nas*  mme  = itf.mme;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_service_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &service_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Could not unpack service request");
    return false;
  }

  uint64_t imsi = s1ap->find_imsi_from_m_tmsi(m_tmsi);
  if (imsi == 0) {
    srsran::console("Could not find IMSI from M-TMSI. M-TMSI 0x%x\n", m_tmsi);
    nas_logger.error("Could not find IMSI from M-TMSI. M-TMSI 0x%x", m_tmsi);
    nas nas_tmp(args, itf);
    nas_tmp.m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
    nas_tmp.m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_tmp.pack_service_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
    s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, nas_tmp.m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    return true;
  }

  nas* nas_ctx = s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx == NULL || nas_ctx->m_emm_ctx.state != EMM_STATE_REGISTERED) {
    srsran::console("UE is not EMM-Registered.\n");
    nas_logger.error("UE is not EMM-Registered.");
    nas nas_tmp(args, itf);
    nas_tmp.m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
    nas_tmp.m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_tmp.pack_service_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
    s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, nas_tmp.m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
    return true;
  }
  emm_ctx_t* emm_ctx = &nas_ctx->m_emm_ctx;
  ecm_ctx_t* ecm_ctx = &nas_ctx->m_ecm_ctx;
  sec_ctx_t* sec_ctx = &nas_ctx->m_sec_ctx;

  mac_valid = nas_ctx->short_integrity_check(nas_rx);
  if (mac_valid) {
    srsran::console("Service Request -- Short MAC valid\n");
    nas_logger.info("Service Request -- Short MAC valid");
    if (ecm_ctx->state == ECM_STATE_CONNECTED) {
      // Release previous context
      nas_logger.info("Service Request -- Releasing previouse ECM context. eNB S1AP Id %d, MME UE S1AP Id %d",
                      ecm_ctx->enb_ue_s1ap_id,
                      ecm_ctx->mme_ue_s1ap_id);
      s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
      s1ap->release_ue_ecm_ctx(ecm_ctx->mme_ue_s1ap_id);
    }

    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;

    // UE not connect. Connect normally.
    srsran::console("Service Request -- User is ECM DISCONNECTED\n");
    nas_logger.info("Service Request -- User is ECM DISCONNECTED");

    // Create ECM context
    ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

    // Set eNB information
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
    memcpy(&ecm_ctx->enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));

    // Save whether secure ESM information transfer is necessary
    ecm_ctx->eit = false;

    // Get UE IP, and uplink F-TEID
    if (emm_ctx->ue_ip.s_addr == 0) {
      nas_logger.error("UE has no valid IP assigned upon reception of service request");
    }

    srsran::console("UE previously assigned IP: %s\n", inet_ntoa(emm_ctx->ue_ip));

    // Re-generate K_eNB
    srsran::security_generate_k_enb(sec_ctx->k_asme, sec_ctx->ul_nas_count, sec_ctx->k_enb);
    nas_logger.info("Generating KeNB with UL NAS COUNT: %d", sec_ctx->ul_nas_count);
    srsran::console("Generating KeNB with UL NAS COUNT: %d\n", sec_ctx->ul_nas_count);
    nas_logger.info(sec_ctx->k_enb, 32, "Key eNodeB (k_enb)");
    srsran::console("UE Ctr TEID %d\n", emm_ctx->sgw_ctrl_fteid.teid);

    // Stop T3413 if running
    if (mme->is_nas_timer_running(T_3413, emm_ctx->imsi)) {
      mme->remove_nas_timer(T_3413, emm_ctx->imsi);
    }

    // Save UE ctx to MME UE S1AP id
    s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
    s1ap->send_initial_context_setup_request(imsi, 5);
    sec_ctx->ul_nas_count++;
  } else {
    srsran::console("Service Request -- Short MAC invalid\n");
    nas_logger.info("Service Request -- Short MAC invalid");
    if (ecm_ctx->state == ECM_STATE_CONNECTED) {
      // Release previous context
      nas_logger.info("Service Request -- Releasing previouse ECM context. eNB S1AP Id %d, MME UE S1AP Id %d",
                      ecm_ctx->enb_ue_s1ap_id,
                      ecm_ctx->mme_ue_s1ap_id);
      s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
      s1ap->release_ue_ecm_ctx(ecm_ctx->mme_ue_s1ap_id);
    }

    // Reset and store context with new mme s1ap id
    nas_ctx->reset();
    memcpy(&ecm_ctx->enb_sri, enb_sri, sizeof(struct sctp_sndrcvinfo));
    ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
    ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
    s1ap->add_nas_ctx_to_mme_ue_s1ap_id_map(nas_ctx);
    s1ap->add_ue_to_enb_set(enb_sri->sinfo_assoc_id, nas_ctx->m_ecm_ctx.mme_ue_s1ap_id);
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    nas_ctx->pack_service_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_UE_IDENTITY_CANNOT_BE_DERIVED_BY_THE_NETWORK);
    s1ap->send_downlink_nas_transport(ecm_ctx->enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id, nas_tx.get(), *enb_sri);

    srsran::console("Service Request -- Short MAC invalid. Sending service reject.\n");
    nas_logger.warning("Service Request -- Short MAC invalid. Sending service reject.");
    nas_logger.info("Service Reject -- eNB_UE_S1AP_ID %d MME_UE_S1AP_ID %d.", enb_ue_s1ap_id, ecm_ctx->mme_ue_s1ap_id);
  }
  return true;
}

bool nas::handle_detach_request(uint32_t                m_tmsi,
                                uint32_t                enb_ue_s1ap_id,
                                struct sctp_sndrcvinfo* enb_sri,
                                srsran::byte_buffer_t*  nas_rx,
                                const nas_init_t&       args,
                                const nas_if_t&         itf)
{
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  nas_logger.info("Detach Request -- S-TMSI 0x%x", m_tmsi);
  srsran::console("Detach Request -- S-TMSI 0x%x\n", m_tmsi);
  nas_logger.info("Detach Request -- eNB UE S1AP Id %d", enb_ue_s1ap_id);
  srsran::console("Detach Request -- eNB UE S1AP Id %d\n", enb_ue_s1ap_id);

  bool                                 mac_valid = false;
  LIBLTE_MME_DETACH_REQUEST_MSG_STRUCT detach_req;

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_detach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &detach_req);
  if (err != LIBLTE_SUCCESS) {
    nas_logger.error("Could not unpack detach request");
    return false;
  }

  uint64_t imsi = s1ap->find_imsi_from_m_tmsi(m_tmsi);
  if (imsi == 0) {
    srsran::console("Could not find IMSI from M-TMSI. M-TMSI 0x%x\n", m_tmsi);
    nas_logger.error("Could not find IMSI from M-TMSI. M-TMSI 0x%x", m_tmsi);
    return true;
  }

  nas* nas_ctx = s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx == NULL) {
    srsran::console("Could not find UE context from IMSI\n");
    nas_logger.error("Could not find UE context from IMSI");
    return true;
  }

  emm_ctx_t* emm_ctx = &nas_ctx->m_emm_ctx;
  ecm_ctx_t* ecm_ctx = &nas_ctx->m_ecm_ctx;
  sec_ctx_t* sec_ctx = &nas_ctx->m_sec_ctx;

  // TS 24.301, Sec 5.5.2.2.1, UE initiated detach request
  if (detach_req.detach_type.switch_off == 0) {
    // UE expects detach accept
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }

    LIBLTE_MME_DETACH_ACCEPT_MSG_STRUCT detach_accept = {};
    err                                               = liblte_mme_pack_detach_accept_msg(&detach_accept,
                                            LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS,
                                            sec_ctx->dl_nas_count,
                                            (LIBLTE_BYTE_MSG_STRUCT*)nas_tx.get());
    if (err != LIBLTE_SUCCESS) {
      nas_logger.error("Error packing Detach Accept\n");
    }

    nas_logger.info("Sending detach accept.\n");
    sec_ctx->dl_nas_count++;
    s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, s1ap->get_next_mme_ue_s1ap_id(), nas_tx.get(), *enb_sri);
  } else {
    nas_logger.info("UE is switched off\n");
  }

  gtpc->send_delete_session_request(emm_ctx->imsi);
  emm_ctx->state = EMM_STATE_DEREGISTERED;
  sec_ctx->ul_nas_count++;

  // Mark E-RABs as de-activated
  for (esm_ctx_t& esm_ctx : nas_ctx->m_esm_ctx) {
    esm_ctx.state = ERAB_DEACTIVATED;
  }

  srsran::console("Received. M-TMSI 0x%x\n", m_tmsi);
  // Received detach request as an initial UE message
  // eNB created new ECM context to send the detach request; this needs to be cleared.
  ecm_ctx->mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();
  ecm_ctx->enb_ue_s1ap_id = enb_ue_s1ap_id;
  s1ap->send_ue_context_release_command(ecm_ctx->mme_ue_s1ap_id);
  return true;
}

bool nas::handle_tracking_area_update_request(uint32_t                m_tmsi,
                                              uint32_t                enb_ue_s1ap_id,
                                              struct sctp_sndrcvinfo* enb_sri,
                                              srsran::byte_buffer_t*  nas_rx,
                                              const nas_init_t&       args,
                                              const nas_if_t&         itf)
{
  auto& nas_logger = srslog::fetch_basic_logger("NAS");

  nas_logger.info("Tracking Area Update Request -- S-TMSI 0x%x", m_tmsi);
  srsran::console("Tracking Area Update Request -- S-TMSI 0x%x\n", m_tmsi);
  nas_logger.info("Tracking Area Update Request -- eNB UE S1AP Id %d", enb_ue_s1ap_id);
  srsran::console("Tracking Area Update Request -- eNB UE S1AP Id %d\n", enb_ue_s1ap_id);

  srsran::console("Warning: Tracking area update requests are not handled yet.\n");
  nas_logger.warning("Tracking area update requests are not handled yet.");

  // Interfaces
  s1ap_interface_nas* s1ap = itf.s1ap;
  hss_interface_nas*  hss  = itf.hss;
  gtpc_interface_nas* gtpc = itf.gtpc;

  // TODO don't search for NAS ctxt, just send that reject
  // with context we could enable integrity protection

  nas nas_tmp(args, itf);
  nas_tmp.m_ecm_ctx.enb_ue_s1ap_id = enb_ue_s1ap_id;
  nas_tmp.m_ecm_ctx.mme_ue_s1ap_id = s1ap->get_next_mme_ue_s1ap_id();

  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    nas_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  nas_tmp.pack_tracking_area_update_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
  s1ap->send_downlink_nas_transport(enb_ue_s1ap_id, nas_tmp.m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), *enb_sri);
  return true;
}

/***************************************
 *
 * Handle Uplink NAS Transport messages
 *
 ***************************************/
bool nas::handle_attach_request(srsran::byte_buffer_t* nas_rx)
{
  uint32_t                                       m_tmsi      = 0;
  uint64_t                                       imsi        = 0;
  LIBLTE_MME_ATTACH_REQUEST_MSG_STRUCT           attach_req  = {};
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn_con_req = {};

  // Get NAS Attach Request and PDN connectivity request messages
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_attach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &attach_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS attach request. Error: %s", liblte_error_text[err]);
    return false;
  }
  // Get PDN Connectivity Request*/
  err = liblte_mme_unpack_pdn_connectivity_request_msg(&attach_req.esm_msg, &pdn_con_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS PDN Connectivity Request. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Get UE IMSI
  if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI) {
    for (int i = 0; i <= 14; i++) {
      imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
    }
    srsran::console("Attach request -- IMSI: %015" PRIu64 "\n", imsi);
    m_logger.info("Attach request -- IMSI: %015" PRIu64 "", imsi);
  } else if (attach_req.eps_mobile_id.type_of_id == LIBLTE_MME_EPS_MOBILE_ID_TYPE_GUTI) {
    m_tmsi = attach_req.eps_mobile_id.guti.m_tmsi;
    imsi   = m_s1ap->find_imsi_from_m_tmsi(m_tmsi);
    srsran::console("Attach request -- M-TMSI: 0x%x\n", m_tmsi);
    m_logger.info("Attach request -- M-TMSI: 0x%x", m_tmsi);
  } else {
    m_logger.error("Unhandled Mobile Id type in attach request");
    return false;
  }

  // Is UE known?
  if (m_emm_ctx.imsi == 0) {
    m_logger.info("Attach request from Unkonwn UE");
    // Get IMSI
    uint64_t imsi = 0;
    for (int i = 0; i <= 14; i++) {
      imsi += attach_req.eps_mobile_id.imsi[i] * std::pow(10, 14 - i);
    }

    // Save IMSI, eNB UE S1AP Id, MME UE S1AP Id and make sure UE is EMM_DEREGISTERED
    m_emm_ctx.imsi  = imsi;
    m_emm_ctx.state = EMM_STATE_DEREGISTERED;

    // Save UE network capabilities
    memcpy(&m_sec_ctx.ue_network_cap, &attach_req.ue_network_cap, sizeof(LIBLTE_MME_UE_NETWORK_CAPABILITY_STRUCT));
    m_sec_ctx.ms_network_cap_present = attach_req.ms_network_cap_present;
    if (attach_req.ms_network_cap_present) {
      memcpy(&m_sec_ctx.ms_network_cap, &attach_req.ms_network_cap, sizeof(LIBLTE_MME_MS_NETWORK_CAPABILITY_STRUCT));
    }

    uint8_t eps_bearer_id              = pdn_con_req.eps_bearer_id; // TODO: Unused
    m_emm_ctx.procedure_transaction_id = pdn_con_req.proc_transaction_id;

    // Initialize NAS count
    m_sec_ctx.ul_nas_count = 0;
    m_sec_ctx.dl_nas_count = 0;

    // Save whether secure ESM information transfer is necessary
    m_ecm_ctx.eit = pdn_con_req.esm_info_transfer_flag_present;

    // Initialize E-RABs
    for (uint i = 0; i < MAX_ERABS_PER_UE; i++) {
      m_esm_ctx[i].state   = ERAB_DEACTIVATED;
      m_esm_ctx[i].erab_id = i;
    }

    // Save attach request type
    m_emm_ctx.attach_type = attach_req.eps_attach_type;

    // Get Authentication Vectors from HSS
    if (!m_hss->gen_auth_info_answer(
            m_emm_ctx.imsi, m_sec_ctx.k_asme, m_sec_ctx.autn, m_sec_ctx.rand, m_sec_ctx.xres)) {
      srsran::console("User not found. IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
      m_logger.info("User not found. IMSI %015" PRIu64 "", m_emm_ctx.imsi);
      return false;
    }

    // Allocate eKSI for this authentication vector
    // Here we assume a new security context thus a new eKSI
    m_sec_ctx.eksi = 0;

    // Save the UE context
    m_s1ap->add_nas_ctx_to_imsi_map(this);

    // Pack NAS Authentication Request in Downlink NAS Transport msg
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    pack_authentication_request(nas_tx.get());

    // Send reply to eNB
    m_s1ap->send_downlink_nas_transport(
        m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

    m_logger.info("DL NAS: Sending Authentication Request");
    srsran::console("DL NAS: Sending Authentication Request\n");
    return true;
  } else {
    m_logger.error("Attach request from known UE");
  }
  return true;
}

bool nas::handle_pdn_connectivity_request(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_PDN_CONNECTIVITY_REQUEST_MSG_STRUCT pdn_con_req = {};

  // Get PDN connectivity request messages
  LIBLTE_ERROR_ENUM err =
      liblte_mme_unpack_pdn_connectivity_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx->msg, &pdn_con_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS PDN Connectivity Request. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Send PDN connectivity reject
  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }

  LIBLTE_MME_PDN_CONNECTIVITY_REJECT_MSG_STRUCT pdn_con_reject = {};
  pdn_con_reject.eps_bearer_id                                 = pdn_con_req.eps_bearer_id;
  pdn_con_reject.proc_transaction_id                           = pdn_con_req.proc_transaction_id;
  pdn_con_reject.esm_cause                                     = LIBLTE_MME_ESM_CAUSE_SERVICE_OPTION_NOT_SUPPORTED;

  err = liblte_mme_pack_pdn_connectivity_reject_msg(&pdn_con_reject, (LIBLTE_BYTE_MSG_STRUCT*)nas_tx.get());
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing PDN connectivity reject");
    srsran::console("Error packing PDN connectivity reject\n");
    return false;
  }

  // Send reply to eNB
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

  m_logger.info("DL NAS: Sending PDN Connectivity Reject");
  srsran::console("DL NAS: Sending PDN Connectivity Reject\n");

  return true;
}

bool nas::handle_authentication_response(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_AUTHENTICATION_RESPONSE_MSG_STRUCT auth_resp = {};
  bool                                          ue_valid  = true;

  // Get NAS authentication response
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_authentication_response_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &auth_resp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Log received authentication response
  srsran::console("Authentication Response -- IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
  m_logger.info("Authentication Response -- IMSI %015" PRIu64 "", m_emm_ctx.imsi);
  m_logger.info(auth_resp.res, 8, "Authentication response -- RES");
  m_logger.info(m_sec_ctx.xres, 8, "Authentication response -- XRES");

  // Check UE authentication
  for (int i = 0; i < 8; i++) {
    if (auth_resp.res[i] != m_sec_ctx.xres[i]) {
      ue_valid = false;
    }
  }

  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  if (!ue_valid) {
    // Authentication rejected
    srsran::console("UE Authentication Rejected.\n");
    m_logger.warning("UE Authentication Rejected.");

    // Send back Athentication Reject
    pack_authentication_reject(nas_tx.get());
    m_logger.info("Downlink NAS: Sending Authentication Reject.");
  } else {
    // Authentication accepted
    srsran::console("UE Authentication Accepted.\n");
    m_logger.info("UE Authentication Accepted.");

    // Send Security Mode Command
    m_sec_ctx.ul_nas_count = 0; // Reset the NAS uplink counter for the right key k_enb derivation
    pack_security_mode_command(nas_tx.get());
    srsran::console("Downlink NAS: Sending NAS Security Mode Command.\n");
  }

  // Send reply
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);
  return true;
}

bool nas::handle_security_mode_complete(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_SECURITY_MODE_COMPLETE_MSG_STRUCT sm_comp = {};

  // Get NAS security mode complete
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_security_mode_complete_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &sm_comp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  // Log security mode complete
  m_logger.info("Security Mode Command Complete -- IMSI: %015" PRIu64 "", m_emm_ctx.imsi);
  srsran::console("Security Mode Command Complete -- IMSI: %015" PRIu64 "\n", m_emm_ctx.imsi);

  // Check wether secure ESM information transfer is required
  srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  if (m_ecm_ctx.eit == true) {
    // Secure ESM information transfer is required
    srsran::console("Sending ESM information request\n");
    m_logger.info("Sending ESM information request");

    // Packing ESM information request
    pack_esm_information_request(nas_tx.get());
    m_s1ap->send_downlink_nas_transport(
        m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);
  } else {
    // Secure ESM information transfer not necessary
    // Sending create session request to SP-GW.
    uint8_t default_bearer = 5;
    m_hss->gen_update_loc_answer(m_emm_ctx.imsi, &m_esm_ctx[default_bearer].qci);
    m_logger.debug("Getting subscription information -- QCI %d", m_esm_ctx[default_bearer].qci);
    srsran::console("Getting subscription information -- QCI %d\n", m_esm_ctx[default_bearer].qci);
    m_gtpc->send_create_session_request(m_emm_ctx.imsi);
  }
  return true;
}

bool nas::handle_attach_complete(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_ATTACH_COMPLETE_MSG_STRUCT                            attach_comp;
  uint8_t                                                          pd, msg_type;
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT_MSG_STRUCT act_bearer;

  // Get NAS authentication response
  std::memset(&attach_comp, 0, sizeof(attach_comp));
  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_attach_complete_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &attach_comp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  err = liblte_mme_unpack_activate_default_eps_bearer_context_accept_msg((LIBLTE_BYTE_MSG_STRUCT*)&attach_comp.esm_msg,
                                                                         &act_bearer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking Activate EPS Bearer Context Accept Msg. Error: %s", liblte_error_text[err]);
    return false;
  }

  srsran::console("Unpacked Attached Complete Message. IMSI %" PRIu64 "\n", m_emm_ctx.imsi);
  srsran::console("Unpacked Activate Default EPS Bearer message. EPS Bearer id %d\n", act_bearer.eps_bearer_id);

  if (act_bearer.eps_bearer_id < 5 || act_bearer.eps_bearer_id > 15) {
    m_logger.error("EPS Bearer ID out of range");
    return false;
  }
  if (m_emm_ctx.state == EMM_STATE_DEREGISTERED) {
    // Attach requested from attach request
    m_gtpc->send_modify_bearer_request(
        m_emm_ctx.imsi, act_bearer.eps_bearer_id, &m_esm_ctx[act_bearer.eps_bearer_id].enb_fteid);

    // Send reply to EMM Info to UE
    srsran::unique_byte_buffer_t nas_tx = srsran::make_byte_buffer();
    if (nas_tx == nullptr) {
      m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
      return false;
    }
    pack_emm_information(nas_tx.get());

    m_s1ap->send_downlink_nas_transport(
        m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

    srsran::console("Sending EMM Information\n");
    m_logger.info("Sending EMM Information");
  }
  m_emm_ctx.state = EMM_STATE_REGISTERED;

  // ---- Phase 5: deliver any store-and-forward SMS queued for this subscriber ----
  deliver_queued_sms();
  return true;
}

bool nas::handle_esm_information_response(srsran::byte_buffer_t* nas_rx)
{
  LIBLTE_MME_ESM_INFORMATION_RESPONSE_MSG_STRUCT esm_info_resp;

  // Get NAS authentication response
  LIBLTE_ERROR_ENUM err =
      srsran_mme_unpack_esm_information_response_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &esm_info_resp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication response. Error: %s", liblte_error_text[err]);
    return false;
  }

  m_logger.info("ESM Info: EPS bearer id %d", esm_info_resp.eps_bearer_id);
  if (esm_info_resp.apn_present) {
    m_logger.info("ESM Info: APN %s", esm_info_resp.apn.apn);
    srsran::console("ESM Info: APN %s\n", esm_info_resp.apn.apn);
  }
  if (esm_info_resp.protocol_cnfg_opts_present) {
    m_logger.info("ESM Info: %d Protocol Configuration Options", esm_info_resp.protocol_cnfg_opts.N_opts);
    srsran::console("ESM Info: %d Protocol Configuration Options\n", esm_info_resp.protocol_cnfg_opts.N_opts);
  }

  // Get subscriber info from HSS
  uint8_t default_bearer = 5;
  m_hss->gen_update_loc_answer(m_emm_ctx.imsi, &m_esm_ctx[default_bearer].qci);
  m_logger.debug("Getting subscription information -- QCI %d", m_esm_ctx[default_bearer].qci);
  srsran::console("Getting subscription information -- QCI %d\n", m_esm_ctx[default_bearer].qci);

  // TODO The packging of GTP-C messages is not ready.
  // This means that GTP-U tunnels are created with function calls, as opposed to GTP-C.
  m_gtpc->send_create_session_request(m_emm_ctx.imsi);
  return true;
}

bool nas::handle_identity_response(srsran::byte_buffer_t* nas_rx)
{
  srsran::unique_byte_buffer_t      nas_tx;
  LIBLTE_MME_ID_RESPONSE_MSG_STRUCT id_resp;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_identity_response_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &id_resp);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS identity response. Error: %s", liblte_error_text[err]);
    return false;
  }

  uint64_t imsi = 0;
  for (int i = 0; i <= 14; i++) {
    imsi += id_resp.mobile_id.imsi[i] * std::pow(10, 14 - i);
  }

  m_logger.info("ID response -- IMSI: %015" PRIu64 "", imsi);
  srsran::console("ID Response -- IMSI: %015" PRIu64 "\n", imsi);

  // Set UE's IMSI
  m_emm_ctx.imsi = imsi;

  // Get Authentication Vectors from HSS
  if (!m_hss->gen_auth_info_answer(imsi, m_sec_ctx.k_asme, m_sec_ctx.autn, m_sec_ctx.rand, m_sec_ctx.xres)) {
    srsran::console("User not found. IMSI %015" PRIu64 "\n", imsi);
    m_logger.info("User not found. IMSI %015" PRIu64 "", imsi);
    return false;
  }
  // Identity reponse from unknown GUTI atach. Assigning new eKSI.
  m_sec_ctx.eksi = 0;

  // Make sure UE context was not previously stored in IMSI map
  nas* nas_ctx = m_s1ap->find_nas_ctx_from_imsi(imsi);
  if (nas_ctx != nullptr) {
    m_logger.warning("UE context already exists.");
    m_s1ap->delete_ue_ctx(imsi);
  }

  // Store UE context im IMSI map
  m_s1ap->add_nas_ctx_to_imsi_map(this);

  // Pack NAS Authentication Request in Downlink NAS Transport msg
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  pack_authentication_request(nas_tx.get());

  // Send reply to eNB
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

  m_logger.info("Downlink NAS: Sent Authentication Request");
  srsran::console("Downlink NAS: Sent Authentication Request\n");
  return true;
}

bool nas::handle_tracking_area_update_request(srsran::byte_buffer_t* nas_rx)
{
  srsran::console("Warning: Tracking Area Update Request messages not handled yet.\n");
  m_logger.warning("Warning: Tracking Area Update Request messages not handled yet.");

  srsran::unique_byte_buffer_t nas_tx;

  /* TAU handling unsupported, therefore send TAU reject with cause IMPLICITLY DETACHED.
   * this will trigger full re-attach by the UE, instead of going to a TAU request loop */
  nas_tx = srsran::make_byte_buffer();
  if (nas_tx == nullptr) {
    m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
    return false;
  }
  // TODO we could enable integrity protection in some cases, but UE should comply anyway
  pack_tracking_area_update_reject(nas_tx.get(), LIBLTE_MME_EMM_CAUSE_IMPLICITLY_DETACHED);
  // Send reply
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

  return true;
}

bool nas::handle_authentication_failure(srsran::byte_buffer_t* nas_rx)
{
  m_logger.info("Received Authentication Failure");

  srsran::unique_byte_buffer_t                 nas_tx;
  LIBLTE_MME_AUTHENTICATION_FAILURE_MSG_STRUCT auth_fail;
  LIBLTE_ERROR_ENUM                            err;

  err = liblte_mme_unpack_authentication_failure_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_rx, &auth_fail);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error unpacking NAS authentication failure. Error: %s", liblte_error_text[err]);
    return false;
  }

  switch (auth_fail.emm_cause) {
    case 20:
      srsran::console("MAC code failure\n");
      m_logger.info("MAC code failure");
      break;
    case 26:
      srsran::console("Non-EPS authentication unacceptable\n");
      m_logger.info("Non-EPS authentication unacceptable");
      break;
    case 21:
      srsran::console("Authentication Failure -- Synchronization Failure\n");
      m_logger.info("Authentication Failure -- Synchronization Failure");
      if (auth_fail.auth_fail_param_present == false) {
        m_logger.error("Missing fail parameter");
        return false;
      }
      if (!m_hss->resync_sqn(m_emm_ctx.imsi, auth_fail.auth_fail_param)) {
        srsran::console("Resynchronization failed. IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
        m_logger.info("Resynchronization failed. IMSI %015" PRIu64 "", m_emm_ctx.imsi);
        return false;
      }
      // Get Authentication Vectors from HSS
      if (!m_hss->gen_auth_info_answer(
              m_emm_ctx.imsi, m_sec_ctx.k_asme, m_sec_ctx.autn, m_sec_ctx.rand, m_sec_ctx.xres)) {
        srsran::console("User not found. IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
        m_logger.info("User not found. IMSI %015" PRIu64 "", m_emm_ctx.imsi);
        return false;
      }

      // Making sure eKSI is different from previous eKSI.
      m_sec_ctx.eksi = (m_sec_ctx.eksi + 1) % 6;

      // Pack NAS Authentication Request in Downlink NAS Transport msg
      nas_tx = srsran::make_byte_buffer();
      if (nas_tx == nullptr) {
        m_logger.error("Couldn't allocate PDU in %s().", __FUNCTION__);
        return false;
      }
      pack_authentication_request(nas_tx.get());

      // Send reply to eNB
      m_s1ap->send_downlink_nas_transport(
          m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_tx.get(), m_ecm_ctx.enb_sri);

      m_logger.info("Downlink NAS: Sent Authentication Request");
      srsran::console("Downlink NAS: Sent Authentication Request\n");
      // TODO Start T3460 Timer!
      break;
  }
  return true;
}

bool nas::handle_detach_request(srsran::byte_buffer_t* nas_msg)
{
  srsran::console("Detach request -- IMSI %015" PRIu64 "\n", m_emm_ctx.imsi);
  m_logger.info("Detach request -- IMSI %015" PRIu64 "", m_emm_ctx.imsi);
  LIBLTE_MME_DETACH_REQUEST_MSG_STRUCT detach_req;

  LIBLTE_ERROR_ENUM err = liblte_mme_unpack_detach_request_msg((LIBLTE_BYTE_MSG_STRUCT*)nas_msg, &detach_req);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Could not unpack detach request");
    return false;
  }

  m_gtpc->send_delete_session_request(m_emm_ctx.imsi);
  m_emm_ctx.state = EMM_STATE_DEREGISTERED;

  // Mark E-RABs as de-activated
  for (esm_ctx_t& esm_ctx : m_esm_ctx) {
    esm_ctx.state = ERAB_DEACTIVATED;
  }

  if (m_ecm_ctx.mme_ue_s1ap_id != 0) {
    m_s1ap->send_ue_context_release_command(m_ecm_ctx.mme_ue_s1ap_id);
  }
  return true;
}

/*Packing/Unpacking helper functions*/
bool nas::pack_authentication_request(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Authentication Request");

  // Pack NAS msg
  LIBLTE_MME_AUTHENTICATION_REQUEST_MSG_STRUCT auth_req;
  memcpy(auth_req.autn, m_sec_ctx.autn, 16);
  memcpy(auth_req.rand, m_sec_ctx.rand, 16);
  auth_req.nas_ksi.tsc_flag = LIBLTE_MME_TYPE_OF_SECURITY_CONTEXT_FLAG_NATIVE;
  auth_req.nas_ksi.nas_ksi  = m_sec_ctx.eksi;

  LIBLTE_ERROR_ENUM err = liblte_mme_pack_authentication_request_msg(&auth_req, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Authentication Request");
    srsran::console("Error packing Authentication Request\n");
    return false;
  }
  return true;
}

bool nas::pack_authentication_reject(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Authentication Reject");

  LIBLTE_MME_AUTHENTICATION_REJECT_MSG_STRUCT auth_rej;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_authentication_reject_msg(&auth_rej, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Authentication Reject");
    srsran::console("Error packing Authentication Reject\n");
    return false;
  }
  return true;
}

bool nas::pack_security_mode_command(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Security Mode Command");

  // Pack NAS PDU
  LIBLTE_MME_SECURITY_MODE_COMMAND_MSG_STRUCT sm_cmd;

  sm_cmd.selected_nas_sec_algs.type_of_eea = (LIBLTE_MME_TYPE_OF_CIPHERING_ALGORITHM_ENUM)m_sec_ctx.cipher_algo;
  sm_cmd.selected_nas_sec_algs.type_of_eia = (LIBLTE_MME_TYPE_OF_INTEGRITY_ALGORITHM_ENUM)m_sec_ctx.integ_algo;

  sm_cmd.nas_ksi.tsc_flag = LIBLTE_MME_TYPE_OF_SECURITY_CONTEXT_FLAG_NATIVE;
  sm_cmd.nas_ksi.nas_ksi  = m_sec_ctx.eksi;

  // Replay UE security cap
  memcpy(sm_cmd.ue_security_cap.eea, m_sec_ctx.ue_network_cap.eea, 8 * sizeof(bool));
  memcpy(sm_cmd.ue_security_cap.eia, m_sec_ctx.ue_network_cap.eia, 8 * sizeof(bool));

  sm_cmd.ue_security_cap.uea_present = m_sec_ctx.ue_network_cap.uea_present;
  memcpy(sm_cmd.ue_security_cap.uea, m_sec_ctx.ue_network_cap.uea, 8 * sizeof(bool));

  sm_cmd.ue_security_cap.uia_present = m_sec_ctx.ue_network_cap.uia_present;
  memcpy(sm_cmd.ue_security_cap.uia, m_sec_ctx.ue_network_cap.uia, 8 * sizeof(bool));

  sm_cmd.ue_security_cap.gea_present = m_sec_ctx.ms_network_cap_present;
  memcpy(sm_cmd.ue_security_cap.gea, m_sec_ctx.ms_network_cap.gea, 8 * sizeof(bool));

  sm_cmd.imeisv_req_present = m_request_imeisv;
  if (m_request_imeisv) {
    sm_cmd.imeisv_req = LIBLTE_MME_IMEISV_REQUESTED;
  }

  sm_cmd.nonce_ue_present  = false;
  sm_cmd.nonce_mme_present = false;

  uint8_t           sec_hdr_type = 3;
  LIBLTE_ERROR_ENUM err          = liblte_mme_pack_security_mode_command_msg(
      &sm_cmd, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    srsran::console("Error packing Authentication Request\n");
    return false;
  }

  // Generate EPS security context
  srsran::security_generate_k_nas(
      m_sec_ctx.k_asme, m_sec_ctx.cipher_algo, m_sec_ctx.integ_algo, m_sec_ctx.k_nas_enc, m_sec_ctx.k_nas_int);

  m_logger.info(m_sec_ctx.k_nas_enc, 32, "Key NAS Encryption (k_nas_enc)");
  m_logger.info(m_sec_ctx.k_nas_int, 32, "Key NAS Integrity (k_nas_int)");

  uint8_t key_enb[32];
  srsran::security_generate_k_enb(m_sec_ctx.k_asme, m_sec_ctx.ul_nas_count, m_sec_ctx.k_enb);
  m_logger.info("Generating KeNB with UL NAS COUNT: %d", m_sec_ctx.ul_nas_count);
  srsran::console("Generating KeNB with UL NAS COUNT: %d\n", m_sec_ctx.ul_nas_count);
  m_logger.info(m_sec_ctx.k_enb, 32, "Key eNodeB (k_enb)");

  // Generate MAC for integrity protection
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);
  return true;
}

bool nas::pack_esm_information_request(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing ESM Information request");

  LIBLTE_MME_ESM_INFORMATION_REQUEST_MSG_STRUCT esm_info_req;
  esm_info_req.eps_bearer_id       = 0;
  esm_info_req.proc_transaction_id = m_emm_ctx.procedure_transaction_id;

  uint8_t sec_hdr_type = LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED;

  m_sec_ctx.dl_nas_count++;
  LIBLTE_ERROR_ENUM err = srsran_mme_pack_esm_information_request_msg(
      &esm_info_req, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing ESM information request");
    srsran::console("Error packing ESM information request\n");
    return false;
  }

  cipher_encrypt(nas_buffer);
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  return true;
}

/*******************************************************************
 * Mobile-terminated SMS over NAS.
 * Builds CP-DATA(RP-DATA(SMS-DELIVER)) and sends it inside a
 * (ciphered + integrity-protected) EMM Downlink NAS Transport.
 * TEST-GRADE: the FIFO thread calls send on the UE's nas ctx directly;
 * fire it at an idle/freshly-attached UE (no locking vs. concurrent NAS).
 *******************************************************************/
static int nas_gsm7_pack(const std::string& s, uint8_t* out)
{
  int acc = 0, nbits = 0, o = 0;
  for (char c : s) {
    acc |= (c & 0x7F) << nbits;
    nbits += 7;
    while (nbits >= 8) { out[o++] = acc & 0xFF; acc >>= 8; nbits -= 8; }
  }
  if (nbits > 0) { out[o++] = acc & 0xFF; }
  return o;
}
static int nas_bcd(const std::string& num, uint8_t* out)
{
  int n = (int)num.size(), o = 0;
  for (int i = 0; i < n; i += 2) {
    uint8_t lo = num[i] - '0';
    uint8_t hi = (i + 1 < n) ? (num[i + 1] - '0') : 0xF;
    out[o++]   = (hi << 4) | lo;
  }
  return o;
}

// ---- Encoding helpers for UCS-2 (non-Latin, e.g. Arabic) SMS ----
// Text arrives as UTF-8. If it is pure 7-bit ASCII we keep the existing GSM-7 default-alphabet
// path unchanged; anything with a byte >= 0x80 is carried as UCS-2 (UTF-16BE, TP-DCS 0x08).
static bool sms_is_ascii(const std::string& s)
{
  for (size_t i = 0; i < s.size(); i++) {
    if ((unsigned char)s[i] > 0x7F) {
      return false;
    }
  }
  return true;
}

// Decode UTF-8 into Unicode code points; malformed bytes map to U+FFFD.
static std::vector<uint32_t> sms_utf8_decode(const std::string& s)
{
  std::vector<uint32_t> cps;
  size_t                i = 0, n = s.size();
  while (i < n) {
    unsigned char c = (unsigned char)s[i];
    uint32_t      cp;
    int           extra;
    if (c < 0x80) {
      cp = c;        extra = 0;
    } else if ((c & 0xE0) == 0xC0) {
      cp = c & 0x1F; extra = 1;
    } else if ((c & 0xF0) == 0xE0) {
      cp = c & 0x0F; extra = 2;
    } else if ((c & 0xF8) == 0xF0) {
      cp = c & 0x07; extra = 3;
    } else {
      cps.push_back(0xFFFD); i++; continue;
    }
    if (i + (size_t)extra >= n) {
      cps.push_back(0xFFFD); break;
    }
    bool ok = true;
    for (int k = 1; k <= extra; k++) {
      unsigned char cc = (unsigned char)s[i + k];
      if ((cc & 0xC0) != 0x80) { ok = false; break; }
      cp = (cp << 6) | (cc & 0x3F);
    }
    if (!ok) { cps.push_back(0xFFFD); i++; continue; }
    i += extra + 1;
    cps.push_back(cp);
  }
  return cps;
}

// Encode code points as UTF-16BE into out, never exceeding max_octets and only stopping on a
// code-point boundary (a surrogate pair is never split). Returns the number of octets written.
static int sms_utf16be_encode(const std::vector<uint32_t>& cps, uint8_t* out, int max_octets)
{
  int o = 0;
  for (size_t k = 0; k < cps.size(); k++) {
    uint32_t cp = cps[k];
    if (cp <= 0xFFFF) {
      if (o + 2 > max_octets) { break; }
      out[o++] = (uint8_t)((cp >> 8) & 0xFF);
      out[o++] = (uint8_t)(cp & 0xFF);
    } else {
      if (o + 4 > max_octets) { break; }
      uint32_t v  = cp - 0x10000;
      uint16_t hi = (uint16_t)(0xD800 + (v >> 10));
      uint16_t lo = (uint16_t)(0xDC00 + (v & 0x3FF));
      out[o++] = (uint8_t)(hi >> 8); out[o++] = (uint8_t)(hi & 0xFF);
      out[o++] = (uint8_t)(lo >> 8); out[o++] = (uint8_t)(lo & 0xFF);
    }
  }
  return o;
}

// Decode UTF-16BE octets back to a UTF-8 string (surrogate pairs handled).
static std::string sms_utf16be_to_utf8(const uint8_t* d, int noct)
{
  std::string out;
  for (int i = 0; i + 1 < noct; i += 2) {
    uint32_t u  = ((uint32_t)d[i] << 8) | d[i + 1];
    uint32_t cp = u;
    if (u >= 0xD800 && u <= 0xDBFF && i + 3 < noct) {
      uint32_t lo = ((uint32_t)d[i + 2] << 8) | d[i + 3];
      if (lo >= 0xDC00 && lo <= 0xDFFF) {
        cp = 0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00);
        i += 2;
      }
    }
    if (cp < 0x80) {
      out.push_back((char)cp);
    } else if (cp < 0x800) {
      out.push_back((char)(0xC0 | (cp >> 6)));
      out.push_back((char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
      out.push_back((char)(0xE0 | (cp >> 12)));
      out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back((char)(0x80 | (cp & 0x3F)));
    } else {
      out.push_back((char)(0xF0 | (cp >> 18)));
      out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back((char)(0x80 | (cp & 0x3F)));
    }
  }
  return out;
}

uint32_t
nas::build_sms_cpdata(const std::string& text,
                      const std::string& sender,
                      const std::string& smsc,
                      uint8_t            cp_ti,
                      uint8_t            rp_mr,
                      uint64_t           scts,
                      uint8_t*           out)
{
  // ---- SMS-DELIVER TPDU (TS 23.040) ----
  uint8_t tpdu[280];
  int     t   = 0;
  tpdu[t++] = 0x04;                      // TP-MTI=DELIVER, TP-MMS=1
  // ---- TP-OA (originating address, TS 23.040 9.1.2.5) ----
  bool numeric = !sender.empty();
  for (size_t i = 0; i < sender.size(); i++) {
    if (sender[i] < '0' || sender[i] > '9') {
      numeric = false;
      break;
    }
  }
  if (numeric) {
    // Real subscriber MSISDN (mobile-originated peer): numeric BCD.
    // Address-Length = number of digits (semi-octets).
    tpdu[t++] = (uint8_t)sender.size();
    tpdu[t++] = 0x81;                    // TON=unknown, NPI=ISDN/telephony
    t += nas_bcd(sender, tpdu + t);
  } else {
    // Network name (e.g. "HamakTel"): alphanumeric. GSM 7-bit packed; Address-Length is the number
    // of semi-octets of the PACKED data (= 2 x packed octets); Type-of-Address = 0xD0 (alphanumeric).
    uint8_t packed[64];
    int     poct = nas_gsm7_pack(sender, packed);
    tpdu[t++]    = (uint8_t)(2 * poct);  // Address-Length in semi-octets of packed data
    tpdu[t++]    = 0xD0;                 // ext=1, TON=101 alphanumeric, NPI=0000 unknown
    memcpy(tpdu + t, packed, poct);
    t += poct;
    // Spare-bit caveat: if the last packed septet leaves >=7 free bits the receiver over-reads one
    // spurious char. "HamakTel" (8 chars -> 7 whole octets) is clean; warn if a future name is not.
    if (8 * poct - 7 * (int)sender.size() >= 7) {
      srslog::fetch_basic_logger("NAS").warning(
          "SMS TP-OA \"%s\": %d chars leave spare septet bits -- handset may show a trailing char",
          sender.c_str(), (int)sender.size());
    }
  }
  tpdu[t++] = 0x00;                      // TP-PID
  // Auto-select coding: pure ASCII keeps the GSM-7 default alphabet (0x00); anything else (Arabic,
  // other non-Latin scripts) is carried as UCS-2 (0x08). Existing Latin messages are unaffected.
  const bool sms_ascii = sms_is_ascii(text);
  tpdu[t++]            = sms_ascii ? 0x00 : 0x08; // TP-DCS
  {                                      // TP-SCTS: original submission time (store-and-forward) or now
    time_t    now = (scts != 0) ? (time_t)scts : time(NULL);
    struct tm lt;
    localtime_r(&now, &lt);
    auto sb   = [](int v) -> uint8_t { return (uint8_t)(((v % 10) << 4) | ((v / 10) % 10)); };
    tpdu[t++] = sb(lt.tm_year % 100);
    tpdu[t++] = sb(lt.tm_mon + 1);
    tpdu[t++] = sb(lt.tm_mday);
    tpdu[t++] = sb(lt.tm_hour);
    tpdu[t++] = sb(lt.tm_min);
    tpdu[t++] = sb(lt.tm_sec);
    // TP-SCTS timezone (TS 23.040 9.2.3.11): the digits above are LOCAL time, so the TZ octet must
    // carry the actual local offset from UTC in quarter-hours (nibble-swapped BCD, sign in bit 3).
    // A hardcoded 0 here made handsets treat local time as UTC and re-add their offset (e.g. +3h).
    long q   = lt.tm_gmtoff / 900;       // offset in quarter-hours (tm_gmtoff is seconds, glibc)
    long aq  = q < 0 ? -q : q;
    uint8_t tz = sb((int)aq);            // same swapped-BCD coding as the fields above
    if (q < 0) {
      tz |= 0x08;                        // bit 3 of the first semi-octet = sign (1 = negative)
    }
    tpdu[t++] = tz;
  }
  // TP-UDL units DIFFER by coding: GSM-7 counts septets, UCS-2 counts octets (both bounded by the
  // 140-octet TP-UD limit -> 160 GSM-7 chars or 70 UCS-2 chars). Concatenation (UDH) is out of scope:
  // over-length messages are truncated on a character boundary with a warning, never emitted oversized.
  srslog::basic_logger& sms_log = srslog::fetch_basic_logger("NAS");
  if (sms_ascii) {
    std::string body = text; // GSM-7 default alphabet (unchanged behaviour)
    if (body.size() > 160) {
      sms_log.warning("SMS: GSM-7 message %zu chars exceeds 160 -- truncated", body.size());
      body.resize(160);
    }
    tpdu[t++] = (uint8_t)body.size();          // TP-UDL = septets
    t += nas_gsm7_pack(body, tpdu + t);        // TP-UD (7-bit packed)
  } else {
    std::vector<uint32_t> cps  = sms_utf8_decode(text); // UCS-2 (UTF-16BE)
    long                  need = 0;
    for (size_t k = 0; k < cps.size(); k++) {
      need += (cps[k] <= 0xFFFF) ? 2 : 4;
    }
    int oct = sms_utf16be_encode(cps, tpdu + t + 1, 140); // encode UD after the UDL byte, 140-octet cap
    if (need > oct) {
      sms_log.warning("SMS: UCS-2 message (%zu chars / %ld octets) exceeds 70-char/140-octet limit -- truncated to %d octets",
                      cps.size(), need, oct);
    }
    tpdu[t] = (uint8_t)oct;                     // TP-UDL = octets
    t += 1 + oct;                               // advance past UDL + UD
  }

  // ---- RP-DATA (network -> MS) (TS 24.011) ----
  uint8_t rp[300];
  int     r = 0;
  rp[r++]   = 0x01;                      // RP-MTI = RP-DATA (n->ms)
  rp[r++]   = rp_mr;                     // RP-Message Reference (unique per RP transaction)
  {                                      // RP-OA = SMSC address
    uint8_t d[16];
    int     dn = nas_bcd(smsc, d);
    rp[r++]    = (uint8_t)(1 + dn);
    rp[r++]    = 0x81;
    memcpy(rp + r, d, dn);
    r += dn;
  }
  rp[r++] = 0x00;                        // RP-DA length 0 (MS implicit)
  rp[r++] = (uint8_t)t;                  // RP-User-Data length = TPDU length
  memcpy(rp + r, tpdu, t);
  r += t;

  // ---- CP-DATA (TS 24.011) ----
  int c    = 0;
  out[c++] = (uint8_t)((cp_ti << 4) | 0x09); // TI flag=0, value=cp_ti + PD=SMS(1001)
  out[c++] = 0x01;                       // CP-Message-Type = CP-DATA
  out[c++] = (uint8_t)r;                 // CP-User-Data length = RP-DATA length
  memcpy(out + c, rp, r);
  c += r;
  return (uint32_t)c;
}

bool nas::send_mt_sms(const std::string& text, const std::string& sender, const std::string& smsc, uint64_t scts)
{
  if (m_ecm_ctx.mme_ue_s1ap_id == 0) {
    srsran::console("SMS: IMSI %015" PRIu64 " has no active S1 connection\n", m_emm_ctx.imsi);
    return false;
  }
  uint8_t  cp[512];
  uint32_t cp_len = build_sms_cpdata(text, sender, smsc, m_sms_cp_ti, m_sms_rp_mr, scts, cp);
  srsran::console("SMS DL>> SMS-DELIVER to IMSI %015" PRIu64 " (TI=%d, RP-MR=%d): \"%s\"\n",
                  m_emm_ctx.imsi,
                  m_sms_cp_ti,
                  m_sms_rp_mr,
                  text.c_str());
  m_logger.info(cp, cp_len, "SMS: CP-DATA (plaintext SMS layers)");
  bool ok = send_cp_message(cp, cp_len);
  // Advance the per-UE CP transaction identifier (0..6) and RP message reference so the
  // next message does not reuse a TI the UE still considers occupied (CP-cause 81).
  m_sms_cp_ti = (m_sms_cp_ti + 1) % 7;
  m_sms_rp_mr++;
  return ok;
}

// Write a 7-octet TP-SCTS/TP-DT timestamp (TS 23.040 9.2.3.11) in swapped-BCD local time with the
// real UTC offset in the TZ octet (same coding as build_sms_cpdata's inline TP-SCTS).
static void sms_encode_timestamp(uint64_t epoch, uint8_t* out)
{
  time_t    now = (epoch != 0) ? (time_t)epoch : time(NULL);
  struct tm lt;
  localtime_r(&now, &lt);
  auto sb  = [](int v) -> uint8_t { return (uint8_t)(((v % 10) << 4) | ((v / 10) % 10)); };
  out[0]   = sb(lt.tm_year % 100);
  out[1]   = sb(lt.tm_mon + 1);
  out[2]   = sb(lt.tm_mday);
  out[3]   = sb(lt.tm_hour);
  out[4]   = sb(lt.tm_min);
  out[5]   = sb(lt.tm_sec);
  long q   = lt.tm_gmtoff / 900;
  long aq  = q < 0 ? -q : q;
  uint8_t tz = sb((int)aq);
  if (q < 0) {
    tz |= 0x08;
  }
  out[6] = tz;
}

// Build a CP-DATA carrying an SMS-STATUS-REPORT (TS 23.040 9.2.2.3) inside RP-DATA (network -> MS).
uint32_t
nas::build_status_report_cpdata(uint8_t tp_mr, const std::string& ra, const std::string& smsc, uint8_t cp_ti,
                                uint8_t rp_mr, uint64_t scts, uint64_t dt, uint8_t st, uint8_t* out)
{
  // ---- SMS-STATUS-REPORT TPDU ----
  uint8_t tpdu[64];
  int     t   = 0;
  tpdu[t++]   = 0x02;                    // TP-MTI = 10 (STATUS-REPORT), TP-MMS/SRQ/UDHI = 0
  tpdu[t++]   = tp_mr;                   // TP-MR: echo the sender's original SUBMIT reference
  {                                      // TP-RA: the recipient's address (numeric)
    tpdu[t++] = (uint8_t)ra.size();      // address-length in digits
    tpdu[t++] = 0x81;                    // TON=unknown, NPI=ISDN
    t += nas_bcd(ra, tpdu + t);
  }
  sms_encode_timestamp(scts, tpdu + t); t += 7; // TP-SCTS: original submission time
  sms_encode_timestamp(dt,   tpdu + t); t += 7; // TP-DT: discharge (delivery) time
  tpdu[t++] = st;                        // TP-ST: status (0x00 delivered, 0x40+ permanent error)

  // ---- RP-DATA (network -> MS) wrapper (identical to the SMS-DELIVER path) ----
  uint8_t rp[128];
  int     r = 0;
  rp[r++]   = 0x01;                      // RP-MTI = RP-DATA (n->ms)
  rp[r++]   = rp_mr;                     // RP-Message Reference
  {
    uint8_t d[16];
    int     dn = nas_bcd(smsc, d);
    rp[r++]    = (uint8_t)(1 + dn);
    rp[r++]    = 0x81;
    memcpy(rp + r, d, dn);
    r += dn;
  }
  rp[r++] = 0x00;                        // RP-DA length 0 (MS implicit)
  rp[r++] = (uint8_t)t;                  // RP-User-Data length = TPDU length
  memcpy(rp + r, tpdu, t);
  r += t;

  // ---- CP-DATA wrapper ----
  int c    = 0;
  out[c++] = (uint8_t)((cp_ti << 4) | 0x09); // TI flag=0, value=cp_ti + PD=SMS(1001)
  out[c++] = 0x01;                       // CP-Message-Type = CP-DATA
  out[c++] = (uint8_t)r;                 // CP-User-Data length = RP-DATA length
  memcpy(out + c, rp, r);
  c += r;
  return (uint32_t)c;
}

// Send an SMS-STATUS-REPORT to the original sender. Mirrors send_mt_sms's TI/RP-MR discipline.
bool nas::send_mt_status_report(uint8_t tp_mr, const std::string& ra, const std::string& smsc, uint64_t scts,
                                uint64_t dt, uint8_t st)
{
  if (m_ecm_ctx.mme_ue_s1ap_id == 0) {
    srsran::console("SMS report: IMSI %015" PRIu64 " has no active S1 connection\n", m_emm_ctx.imsi);
    return false;
  }
  uint8_t  cp[512];
  uint32_t cp_len = build_status_report_cpdata(tp_mr, ra, smsc, m_sms_cp_ti, m_sms_rp_mr, scts, dt, st, cp);
  srsran::console("SMS DL>> STATUS-REPORT to IMSI %015" PRIu64 " (TI=%d, RP-MR=%d, TP-MR=%d, TP-ST=0x%02x)\n",
                  m_emm_ctx.imsi, m_sms_cp_ti, m_sms_rp_mr, tp_mr, st);
  m_logger.info(cp, cp_len, "SMS: STATUS-REPORT CP-DATA (plaintext SMS layers)");
  bool ok     = send_cp_message(cp, cp_len);
  m_sms_cp_ti = (m_sms_cp_ti + 1) % 7;
  m_sms_rp_mr++;
  return ok;
}

// Unpack GSM 7-bit default-alphabet septets into ASCII (no over-read past n_octets).
static void nas_gsm7_unpack(const uint8_t* data, int n_septets, int n_octets, char* out)
{
  int acc = 0, nbits = 0, o = 0, i = 0;
  while (o < n_septets) {
    if (nbits < 7 && i < n_octets) {
      acc |= data[i++] << nbits;
      nbits += 8;
    }
    if (nbits < 7) {
      break;
    }
    out[o++] = (char)(acc & 0x7F);
    acc >>= 7;
    nbits -= 7;
  }
  out[o] = '\0';
}

// Acknowledge a CP-DATA received from the UE. TS 24.011 requires this; without it the UE
// retransmits and the transaction/TI never releases. ti_flag is the flag to send back:
// for a UE-originated (mobile-originated) transaction the network responds with flag 1,
// for a network-originated (mobile-terminated) transaction with flag 0.
bool nas::send_cp_ack(uint8_t ti_value, uint8_t ti_flag)
{
  uint8_t cp[2];
  cp[0] = (uint8_t)((ti_flag << 7) | (ti_value << 4) | 0x09); // TI flag/value + PD=SMS
  cp[1] = 0x04;                                               // CP-ACK
  m_logger.info("SMS DL>> CP-ACK (TI=%d flag=%d)", ti_value, ti_flag);
  srsran::console("SMS DL>> CP-ACK (TI=%d flag=%d)\n", ti_value, ti_flag);
  return send_cp_message(cp, sizeof(cp));
}

// Handle a mobile-originated SMS: decode CP-DATA -> RP-DATA(ms->n) -> SMS-SUBMIT, log it,
// and send an RP-ACK (n->ms) so the sending phone's UI shows "sent". No routing here.
bool nas::handle_mo_sms(const uint8_t* cp, uint32_t cp_len, uint8_t ti_value, uint8_t resp_flag)
{
  m_logger.info(cp, cp_len, "SMS UL<< raw CP message");
  if (cp_len < 5) {
    m_logger.warning("SMS MO: CP message too short (%d)", cp_len);
    return false;
  }
  const uint8_t* rp     = cp + 3;                 // skip CP header (TI, CP-DATA, CP-UD len)
  int            rp_len = (int)cp_len - 3;

  // ---- RP-DATA (ms->n): RP-MTI, RP-MR, RP-OA(orig, usually empty), RP-DA(SMSC), RP-UD ----
  uint8_t rp_mr = rp[1];
  int     i     = 2;
  uint8_t rp_oa_len = rp[i];
  i += 1 + rp_oa_len;
  uint8_t rp_da_len = rp[i];
  i += 1 + rp_da_len;                             // RP-DA is the SMSC the phone is configured with
  uint8_t        rp_ud_len = rp[i++];
  const uint8_t* tpdu      = &rp[i];
  int            tpdu_len  = rp_ud_len;
  if (i + tpdu_len > rp_len) {
    tpdu_len = rp_len - i; // guard against truncation
  }

  // ---- SMS-SUBMIT TPDU (TS 23.040 9.2.2.2) ----
  int     j      = 0;
  uint8_t first  = tpdu[j++];                      // TP-MTI/RD/VPF/SRR/UDHI/RP
  uint8_t tp_mr  = tpdu[j++];                      // TP-MR
  uint8_t da_dig = tpdu[j++];                      // TP-DA length in DIGITS (semi-octets)
  uint8_t da_toa = tpdu[j++];                      // TP-DA type of address
  int     da_oct = (da_dig + 1) / 2;
  char    da_num[40];
  int     nn = 0;
  for (int k = 0; k < da_oct; k++) {
    uint8_t oct = tpdu[j + k];
    uint8_t lo  = oct & 0x0F;
    uint8_t hi  = (oct >> 4) & 0x0F;
    if (nn < da_dig && lo <= 9) {
      da_num[nn++] = (char)('0' + lo);
    }
    if (nn < da_dig && hi <= 9) {
      da_num[nn++] = (char)('0' + hi);
    }
  }
  da_num[nn] = '\0';
  j += da_oct;
  uint8_t tp_pid = tpdu[j++];
  uint8_t tp_dcs = tpdu[j++];
  uint8_t vpf    = (first >> 3) & 0x03;            // TP-VPF: 0 absent, 2 relative(1), 1/3 (7 octets)
  if (vpf == 0x02) {
    j += 1;
  } else if (vpf == 0x01 || vpf == 0x03) {
    j += 7;
  }
  uint8_t        tp_udl = tpdu[j++];               // TP-UDL (septets for GSM-7)
  const uint8_t* tp_ud  = &tpdu[j];
  int            ud_oct = tpdu_len - j;
  if (ud_oct < 0) {
    ud_oct = 0;
  }

  // Decode TP-UD per TP-DCS: bits 3-2 = 00 -> GSM-7 default alphabet, 10 -> UCS-2. TP-UDL counts
  // septets for GSM-7 but octets for UCS-2. Messages carrying a UDH (concatenation) are not decoded.
  std::string text;
  const char* sms_enc = "GSM-7";
  bool        udhi    = (first & 0x40) != 0;
  int         dcs_cls = tp_dcs & 0x0C;
  if (udhi) {
    sms_enc = "UDH (unsupported)";
    text    = "<undecoded: UDH/concatenated>";
  } else if (dcs_cls == 0x08) {
    int noct = (tp_udl <= ud_oct) ? tp_udl : ud_oct; // TP-UDL = octet count for UCS-2
    text     = sms_utf16be_to_utf8(tp_ud, noct);
    sms_enc  = "UCS-2";
  } else if (dcs_cls == 0x00) {
    char tmp[400] = {0};
    nas_gsm7_unpack(tp_ud, tp_udl, ud_oct, tmp);
    text = tmp;
  } else {
    sms_enc = "8-bit/other";
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "<undecoded: DCS 0x%02x, %d octets>", tp_dcs, ud_oct);
    text = tmp;
  }

  m_logger.info("SMS UL<< MO-SUBMIT from IMSI %015" PRIu64 " to \"%s\" (toa 0x%02x) | "
                "TP-PID 0x%02x TP-DCS 0x%02x [%s] TP-UDL %d TP-MR %d first 0x%02x | ul_nas_count=%d",
                m_emm_ctx.imsi, da_num, da_toa, tp_pid, tp_dcs, sms_enc, tp_udl, tp_mr, first, m_sec_ctx.ul_nas_count);
  srsran::console("SMS UL<< MO-SUBMIT from IMSI %015" PRIu64 " to \"%s\" [%s]: \"%s\"\n",
                  m_emm_ctx.imsi, da_num, sms_enc, text.c_str());

  // ---- RP-ACK (n->ms) inside a CP-DATA, echoing the UE's RP-MR, so the phone shows "sent" ----
  uint8_t ack[5];
  ack[0] = (uint8_t)((resp_flag << 7) | (ti_value << 4) | 0x09); // CP TI (same value, network=peer)
  ack[1] = 0x01;                                                 // CP-DATA
  ack[2] = 0x02;                                                 // CP-User-Data length
  ack[3] = 0x03;                                                 // RP-MTI = RP-ACK (n->ms)
  ack[4] = rp_mr;                                                // echo RP-Message-Reference
  m_logger.info("SMS DL>> RP-ACK (TI=%d flag=%d, RP-MR=%d)", ti_value, resp_flag, rp_mr);
  srsran::console("SMS DL>> RP-ACK (TI=%d flag=%d, RP-MR=%d) -- MO delivery acknowledged\n", ti_value, resp_flag, rp_mr);
  send_cp_message(ack, sizeof(ack));

  // ---- SMS-STATUS-REPORT: did the sender request a delivery report? (TP-SRR = bit 5 of octet 1) ----
  bool srr = (first & 0x20) != 0;
  m_logger.info("SMS SRR: TP-SRR=%d (TP-MR=%d) from IMSI %015" PRIu64, srr ? 1 : 0, tp_mr, m_emm_ctx.imsi);
  srsran::console("SMS SRR: delivery report %s (TP-MR=%d)\n", srr ? "REQUESTED" : "not requested", tp_mr);

  // ---- SMSC forwards the accepted MO message toward its destination ----
  // TP-SCTS for the eventual SMS-DELIVER is stamped now, at SMSC receipt.
  route_mo_sms(m_emm_ctx.imsi, std::string(da_num), text, (uint64_t)time(NULL), srr, tp_mr);
  return true;
}

// Wrap a raw CP message (CP-DATA or CP-ACK) in a ciphered+integrity-protected
// EMM Downlink NAS Transport and send it to this UE.
bool nas::send_cp_message(const uint8_t* cp, uint32_t cp_len)
{
  if (m_ecm_ctx.mme_ue_s1ap_id == 0) {
    return false;
  }
  LIBLTE_MME_DOWNLINK_NAS_TRANSPORT_MSG_STRUCT dl;
  memcpy(dl.nas_msg.msg, cp, cp_len);
  dl.nas_msg.N_bytes = cp_len;

  srsran::unique_byte_buffer_t nas_buffer = srsran::make_byte_buffer();
  if (nas_buffer == nullptr) {
    m_logger.error("SMS: could not allocate NAS buffer");
    return false;
  }
  uint8_t sec_hdr_type = LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED;
  m_sec_ctx.dl_nas_count++;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_downlink_nas_transport_msg(
      &dl, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer.get());
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("SMS: error packing Downlink NAS Transport");
    return false;
  }
  cipher_encrypt(nas_buffer.get());
  uint8_t mac[4];
  integrity_generate(nas_buffer.get(), mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  m_logger.info("SMS DL>> NAS Transport on the wire, dl_nas_count=%d", m_sec_ctx.dl_nas_count);
  m_logger.info(nas_buffer->msg, nas_buffer->N_bytes, "SMS: Downlink NAS Transport (on the wire)");
  m_s1ap->send_downlink_nas_transport(
      m_ecm_ctx.enb_ue_s1ap_id, m_ecm_ctx.mme_ue_s1ap_id, nas_buffer.get(), m_ecm_ctx.enb_sri);
  return true;
}

// ---- Phase 5 store-and-forward: shared state ----
std::map<std::string, uint64_t>                nas::m_msisdn_to_imsi;
std::map<uint64_t, std::string>                nas::m_imsi_to_msisdn;
std::map<uint64_t, std::vector<queued_sms_t> > nas::m_sms_queue;
std::deque<queued_sms_t>                       nas::m_sms_outbox;
std::map<uint64_t, int>                        nas::m_sms_attach_budget;
std::mutex                                     nas::m_sms_mutex;
std::condition_variable                        nas::m_sms_work_cv;
std::condition_variable                        nas::m_sms_ack_cv;
uint64_t                                       nas::m_sms_ack_imsi  = 0;
uint8_t                                        nas::m_sms_ack_mr    = 0;
int                                            nas::m_sms_ack_state = 0;

// Delivery-worker tuning.
static const int SMS_ACK_TIMEOUT_S   = 12; // wait this long for a message's RP-ACK before giving up
static const int SMS_RETRY_BACKOFF_S = 20; // after a failed/unacked send, pause before retrying
static const int SMS_MAX_ATTEMPTS    = 3;  // drop a message after this many failed delivery attempts

// Safety limits (runaway protection).
static const size_t SMS_MAX_QUEUE_PER_IMSI = 50;       // reject store-and-forward beyond this per IMSI
static const size_t SMS_MAX_OUTBOX         = 100;      // reject deliver-now beyond this many in flight
static const long   SMS_MAX_QUEUE_FILE     = 1048576;  // 1 MiB cap on the persistence file
static const int    SMS_MAX_PER_ATTACH     = 5;        // hard cap on messages drained per attach, per IMSI
static const int    SMS_DRAIN_GAP_MS       = 300;      // minimum gap between successive deliveries (rate limit)

static std::string sms_trim(std::string s)
{
  while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) {
    s.pop_back();
  }
  return s;
}

// Resolve an SMS file path: environment override if set and non-empty, else the built-in default.
//   SRSEPC_SMS_ROUTING  MSISDN->IMSI map        (see sms_routing_candidates for the search order)
//   SRSEPC_SMS_FIFO     network-originated FIFO (default: /tmp/srsepc_sms)
//   SRSEPC_SMS_QUEUE    store-and-forward file  (default: /tmp/srsepc_sms_queue)
static const char* sms_env_path(const char* var, const char* def)
{
  const char* v = getenv(var);
  return (v != nullptr && v[0] != '\0') ? v : def;
}

// Ordered locations to look for the routing table. SRSEPC_SMS_ROUTING is authoritative; otherwise
// try the working directory, then the standard config dir. The SUDO_USER branch matters because
// under `sudo` HOME is /root, not the operator's home, so $HOME alone would miss the file.
static std::vector<std::string> sms_routing_candidates()
{
  std::vector<std::string> c;
  const char*              env = getenv("SRSEPC_SMS_ROUTING");
  if (env != nullptr && env[0] != '\0') {
    c.push_back(env); // explicit override: do not fall back
    return c;
  }
  c.push_back("sms_routing.csv"); // 1) current working directory
  const char* home = getenv("HOME");
  if (home != nullptr && home[0] != '\0') {
    c.push_back(std::string(home) + "/.config/srsran/sms_routing.csv"); // 2) $HOME config dir
  }
  const char* sudo_user = getenv("SUDO_USER"); // 3) invoking user's real home, even under sudo
  if (sudo_user != nullptr && sudo_user[0] != '\0') {
    struct passwd* pw = getpwnam(sudo_user);
    if (pw != nullptr && pw->pw_dir != nullptr && pw->pw_dir[0] != '\0') {
      c.push_back(std::string(pw->pw_dir) + "/.config/srsran/sms_routing.csv");
    }
  }
  return c;
}

void nas::load_sms_routing()
{
  srslog::basic_logger&    logger     = srslog::fetch_basic_logger("NAS");
  std::vector<std::string> candidates = sms_routing_candidates();
  std::ifstream            f;
  std::string              used;
  for (size_t k = 0; k < candidates.size(); k++) {
    f.open(candidates[k].c_str());
    if (f.is_open()) {
      used = candidates[k];
      break;
    }
    f.clear();
  }

  int n = 0;
  if (f.is_open()) {
    std::string line;
    while (std::getline(f, line)) {
      if (line.empty() || line[0] == '#') {
        continue;
      }
      size_t c = line.find(',');
      if (c == std::string::npos) {
        continue;
      }
      std::string msisdn = sms_trim(line.substr(0, c));
      uint64_t    imsi   = strtoull(sms_trim(line.substr(c + 1)).c_str(), nullptr, 10);
      if (msisdn.empty() || imsi == 0) {
        continue;
      }
      m_msisdn_to_imsi[msisdn] = imsi;
      m_imsi_to_msisdn[imsi]   = msisdn;
      n++;
    }
  }

  if (used.empty()) {
    std::string tried;
    for (size_t k = 0; k < candidates.size(); k++) {
      tried += (k ? ", " : "") + candidates[k];
    }
    logger.warning("SMS routing: no routing table found (tried: %s) -- set SRSEPC_SMS_ROUTING or place "
                   "sms_routing.csv in the CWD or ~/.config/srsran", tried.c_str());
    used = candidates.empty() ? std::string("sms_routing.csv") : candidates[0];
  }
  logger.info("SMS routing: loaded %d MSISDN->IMSI mapping(s) from %s", n, used.c_str());
  srsran::console("SMS routing: loaded %d MSISDN->IMSI mapping(s) from %s\n", n, used.c_str());
}

void nas::load_sms_queue()
{
  srslog::basic_logger& logger = srslog::fetch_basic_logger("NAS");
  const char*           path   = sms_env_path("SRSEPC_SMS_QUEUE", "/tmp/srsepc_sms_queue");
  std::ifstream         f(path);
  int                   n = 0;
  if (f.is_open()) {
    std::string line;
    while (std::getline(f, line)) {
      if (line.empty()) {
        continue;
      }
      int ntabs = 0;
      for (size_t i = 0; i < line.size(); i++) {
        if (line[i] == '\t') {
          ntabs++;
        }
      }
      if (ntabs >= 9) {
        // New format: dest_imsi \t kind \t addr \t scts \t srr \t rep_imsi \t rep_mr \t dt \t st \t text
        size_t p[9];
        size_t s = 0;
        for (int k = 0; k < 9; k++) {
          p[k] = line.find('\t', s);
          s    = p[k] + 1;
        }
        auto fld = [&](int k) -> std::string {
          size_t a = (k == 0) ? 0 : p[k - 1] + 1;
          return line.substr(a, p[k] - a);
        };
        uint64_t     dest = strtoull(fld(0).c_str(), nullptr, 10);
        queued_sms_t q;
        q.kind          = (uint8_t)strtoul(fld(1).c_str(), nullptr, 10);
        q.sender_msisdn = fld(2);
        q.scts          = strtoull(fld(3).c_str(), nullptr, 10);
        q.srr           = strtoul(fld(4).c_str(), nullptr, 10) != 0;
        q.rep_imsi      = strtoull(fld(5).c_str(), nullptr, 10);
        q.rep_mr        = (uint8_t)strtoul(fld(6).c_str(), nullptr, 10);
        q.dt            = strtoull(fld(7).c_str(), nullptr, 10);
        q.st            = (uint8_t)strtoul(fld(8).c_str(), nullptr, 10);
        q.text          = line.substr(p[8] + 1);
        q.imsi          = dest;
        m_sms_queue[dest].push_back(q);
        n++;
      } else if (ntabs == 3) {
        // Legacy format (pre-status-report): dest_imsi \t sender \t scts \t text
        size_t p1 = line.find('\t'), p2 = line.find('\t', p1 + 1), p3 = line.find('\t', p2 + 1);
        uint64_t     dest = strtoull(line.substr(0, p1).c_str(), nullptr, 10);
        queued_sms_t q;
        q.sender_msisdn = line.substr(p1 + 1, p2 - p1 - 1);
        q.scts          = strtoull(line.substr(p2 + 1, p3 - p2 - 1).c_str(), nullptr, 10);
        q.text          = line.substr(p3 + 1);
        q.imsi          = dest;
        m_sms_queue[dest].push_back(q);
        n++;
      }
    }
  }
  logger.info("SMS queue: loaded %d persisted message(s) from %s", n, path);
  srsran::console("SMS queue: loaded %d persisted message(s)\n", n);
}

// Rewrite the persistence file from the in-memory queue. Caller must hold m_sms_mutex.
// Bounded by SMS_MAX_QUEUE_FILE so a bug can never grow the file without limit.
void nas::persist_sms_queue()
{
  std::ofstream f(sms_env_path("SRSEPC_SMS_QUEUE", "/tmp/srsepc_sms_queue"), std::ios::trunc);
  if (!f.is_open()) {
    return;
  }
  long written = 0;
  bool capped  = false;
  for (std::map<uint64_t, std::vector<queued_sms_t> >::iterator it = m_sms_queue.begin(); it != m_sms_queue.end();
       ++it) {
    for (size_t i = 0; i < it->second.size(); i++) {
      const queued_sms_t& m = it->second[i];
      // Format: dest_imsi \t kind \t addr \t scts \t srr \t rep_imsi \t rep_mr \t dt \t st \t text
      std::string rec = std::to_string(it->first) + '\t' + std::to_string((unsigned)m.kind) + '\t' +
                        m.sender_msisdn + '\t' + std::to_string(m.scts) + '\t' +
                        std::to_string(m.srr ? 1 : 0) + '\t' + std::to_string(m.rep_imsi) + '\t' +
                        std::to_string((unsigned)m.rep_mr) + '\t' + std::to_string(m.dt) + '\t' +
                        std::to_string((unsigned)m.st) + '\t' + m.text + '\n';
      if (written + (long)rec.size() > SMS_MAX_QUEUE_FILE) {
        capped = true;
        break;
      }
      f << rec;
      written += (long)rec.size();
    }
    if (capped) {
      break;
    }
  }
  if (capped) {
    srslog::fetch_basic_logger("NAS").warning("SMS queue file hit %ld-byte cap -- some entries not persisted",
                                              SMS_MAX_QUEUE_FILE);
  }
}

// Enqueue a fully-built job for a destination IMSI, then wake the delivery worker.
//  - ATTACHED  -> transient outbox (deliver now). The persistent queue/file is NOT touched.
//  - OFFLINE   -> persistent store-and-forward queue (bounded per IMSI), persisted to disk.
// The worker is the single point that transmits, so nothing is ever sent back-to-back. Handles both
// SMS-DELIVER (kind 0) and SMS-STATUS-REPORT (kind 1) jobs identically.
void nas::sms_enqueue(uint64_t dest_imsi, const queued_sms_t& job)
{
  srslog::basic_logger& logger   = srslog::fetch_basic_logger("NAS");
  nas*                  dest      = s1ap::get_instance()->find_nas_ctx_from_imsi(dest_imsi);
  bool                  attached  = (dest != nullptr && dest->m_ecm_ctx.mme_ue_s1ap_id != 0);
  const char*           kind_str  = (job.kind == 1) ? "STATUS-REPORT" : "SMS";

  std::lock_guard<std::mutex> lock(m_sms_mutex);
  if (attached) {
    if (m_sms_outbox.size() >= SMS_MAX_OUTBOX) {
      logger.warning("SMS route: outbox full (%zu) -- rejecting deliver-now for IMSI %015" PRIu64,
                     m_sms_outbox.size(), dest_imsi);
      srsran::console("SMS route: outbox full -- REJECTED deliver-now for IMSI %015" PRIu64 "\n", dest_imsi);
      return;
    }
    queued_sms_t ob = job;
    ob.imsi         = dest_imsi;
    ob.attempts     = 0;
    m_sms_outbox.push_back(ob);
    srsran::console("SMS route: %s for IMSI %015" PRIu64 " ATTACHED -> delivering now (outbox %zu)\n",
                    kind_str, dest_imsi, m_sms_outbox.size());
    logger.info("SMS route: %s destination attached, queued in outbox (%zu in flight)", kind_str,
                m_sms_outbox.size());
  } else {
    std::vector<queued_sms_t>& q = m_sms_queue[dest_imsi];
    if (q.size() >= SMS_MAX_QUEUE_PER_IMSI) {
      logger.warning("SMS route: queue for IMSI %015" PRIu64 " at cap (%zu) -- rejecting", dest_imsi, q.size());
      srsran::console("SMS route: queue for IMSI %015" PRIu64 " at cap (%zu) -- REJECTED\n", dest_imsi, q.size());
      if (q.empty()) {
        m_sms_queue.erase(dest_imsi);
      }
      return;
    }
    queued_sms_t item = job;
    item.imsi         = dest_imsi;
    item.attempts     = 0;
    q.push_back(item);
    persist_sms_queue();
    srsran::console("SMS route: %s for IMSI %015" PRIu64 " NOT attached -> QUEUED (%zu pending)\n",
                    kind_str, dest_imsi, q.size());
    logger.info("SMS route: %s destination not attached, queued & persisted (%zu pending)", kind_str, q.size());
  }
  m_sms_work_cv.notify_one();
}

// Convenience wrapper: enqueue an SMS-DELIVER, optionally carrying a status-report request (TP-SRR).
void nas::deliver_or_queue(uint64_t dest_imsi, const std::string& sender_msisdn, const std::string& text,
                           uint64_t scts, bool srr, uint64_t rep_imsi, uint8_t rep_mr)
{
  queued_sms_t job;
  job.kind          = 0;
  job.sender_msisdn = sender_msisdn;
  job.text          = text;
  job.scts          = scts;
  job.srr           = srr;
  job.rep_imsi      = rep_imsi;
  job.rep_mr        = rep_mr;
  sms_enqueue(dest_imsi, job);
}

// Build a STATUS-REPORT for a delivered/failed DELIVER and enqueue it back to the original sender.
// Must be called WITHOUT holding m_sms_mutex (sms_enqueue re-locks). st: 0x00 delivered, 0x40+ error.
void nas::sms_emit_report(const queued_sms_t& delivered, uint64_t recipient_imsi, uint8_t st)
{
  srslog::basic_logger& logger = srslog::fetch_basic_logger("NAS");
  // TP-RA = the recipient's MSISDN (the address the original message was addressed to). m_imsi_to_msisdn
  // is populated once at startup and never mutated, so this read needs no lock.
  std::map<uint64_t, std::string>::iterator rit = m_imsi_to_msisdn.find(recipient_imsi);
  std::string ra = (rit != m_imsi_to_msisdn.end()) ? rit->second : std::to_string(recipient_imsi);

  queued_sms_t rep;
  rep.kind          = 1;                    // STATUS-REPORT
  rep.sender_msisdn = ra;                   // TP-RA (recipient address)
  rep.scts          = delivered.scts;       // original submission time
  rep.rep_mr        = delivered.rep_mr;     // TP-MR to echo (matches the sender's outbox entry)
  rep.dt            = (uint64_t)time(NULL);  // discharge (delivery) time = now
  rep.st            = st;

  srsran::console("SMS report: %s -> STATUS-REPORT to sender IMSI %015" PRIu64
                  " (TP-MR=%d, TP-ST=0x%02x, recipient %s)\n",
                  (st == 0x00) ? "DELIVERED" : "FAILED", delivered.rep_imsi, rep.rep_mr, st, ra.c_str());
  logger.info("SMS report: STATUS-REPORT queued to IMSI %015" PRIu64 " TP-MR=%d TP-ST=0x%02x",
              delivered.rep_imsi, rep.rep_mr, st);
  sms_enqueue(delivered.rep_imsi, rep);
}

// Resolve TP-DA -> destination IMSI, then deliver-or-queue via the worker.
void nas::route_mo_sms(uint64_t from_imsi, const std::string& to_msisdn, const std::string& text, uint64_t scts,
                       bool srr, uint8_t orig_mr)
{
  srslog::basic_logger& logger = srslog::fetch_basic_logger("NAS");
  std::string           from_msisdn = "unknown";
  std::map<uint64_t, std::string>::iterator fit = m_imsi_to_msisdn.find(from_imsi);
  if (fit != m_imsi_to_msisdn.end()) {
    from_msisdn = fit->second;
  }

  std::map<std::string, uint64_t>::iterator it = m_msisdn_to_imsi.find(to_msisdn);
  if (it == m_msisdn_to_imsi.end()) {
    logger.warning("SMS route: from IMSI %015" PRIu64 " (MSISDN %s) TP-DA \"%s\" UNRESOLVED -- dropping",
                   from_imsi, from_msisdn.c_str(), to_msisdn.c_str());
    srsran::console("SMS route: TP-DA \"%s\" not in routing table -- accepted at SMSC but undeliverable\n",
                    to_msisdn.c_str());
    return;
  }
  uint64_t dest_imsi = it->second;
  logger.info("SMS route: from IMSI %015" PRIu64 " (MSISDN %s) -> \"%s\" resolved to IMSI %015" PRIu64 " (SRR=%d)",
              from_imsi, from_msisdn.c_str(), to_msisdn.c_str(), dest_imsi, srr ? 1 : 0);
  srsran::console("SMS route: from MSISDN %s -> \"%s\" resolved to IMSI %015" PRIu64 "%s\n",
                  from_msisdn.c_str(), to_msisdn.c_str(), dest_imsi,
                  srr ? " (delivery report requested)" : "");

  // If a status report was requested, carry the requester (from_imsi) + their TP-MR with the message
  // so the report can be generated and sent back once the recipient's RP-ACK confirms delivery.
  if (srr) {
    srsran::console("SMS report: pending report recorded for IMSI %015" PRIu64 " (TP-MR=%d) on delivery to %015" PRIu64 "\n",
                    from_imsi, orig_mr, dest_imsi);
    logger.info("SMS report: pending report recorded (requester IMSI %015" PRIu64 ", TP-MR %d, dest %015" PRIu64 ")",
                from_imsi, orig_mr, dest_imsi);
  }
  deliver_or_queue(dest_imsi, from_msisdn, text, scts, srr, from_imsi, orig_mr);
}

// Called at the end of attach (S1AP RX thread): grant this subscriber a bounded delivery budget
// for this attach and wake the worker. It must NOT send here -- this runs on the same thread that
// processes the UE's RP-ACK, so a blocking send would deadlock.
void nas::deliver_queued_sms()
{
  uint64_t imsi    = m_emm_ctx.imsi;
  size_t   pending = 0;
  int      budget  = 0;
  {
    std::lock_guard<std::mutex> lock(m_sms_mutex);
    std::map<uint64_t, std::vector<queued_sms_t> >::iterator it = m_sms_queue.find(imsi);
    pending = (it != m_sms_queue.end()) ? it->second.size() : 0;
    if (pending > 0) {
      budget                     = (int)std::min(pending, (size_t)SMS_MAX_PER_ATTACH);
      m_sms_attach_budget[imsi]  = budget;
    }
  }
  if (pending > 0) {
    srsran::console("SMS deliver-on-attach: IMSI %015" PRIu64 " has %zu pending -> will deliver up to %d now\n",
                    imsi, pending, budget);
    m_logger.info("SMS deliver-on-attach: IMSI %015" PRIu64 " has %zu pending, budget %d, waking worker",
                  imsi, pending, budget);
    if (pending > (size_t)SMS_MAX_PER_ATTACH) {
      m_logger.warning("SMS deliver-on-attach: IMSI %015" PRIu64 " capped at %d this attach (%zu remain queued)",
                       imsi, SMS_MAX_PER_ATTACH, pending - SMS_MAX_PER_ATTACH);
    }
  }
  m_sms_work_cv.notify_one();
}

// S1AP RX thread -> worker: an RP-ACK / RP-ERROR / CP-ERROR arrived from a UE we may be awaiting.
void nas::notify_sms_ack(uint64_t imsi, uint8_t rp_mr, bool success)
{
  std::lock_guard<std::mutex> lock(m_sms_mutex);
  if (m_sms_ack_imsi == 0 || m_sms_ack_imsi != imsi) {
    return; // not awaiting anything from this UE (late/duplicate ack) -- ignore
  }
  // Match RP-MR when the UE echoes it; otherwise accept on IMSI alone.
  if (rp_mr != 0xFF && rp_mr != m_sms_ack_mr) {
    return;
  }
  m_sms_ack_state = success ? 1 : 2;
  m_sms_ack_cv.notify_one();
}

// Send one job (SMS-DELIVER or STATUS-REPORT) to an attached UE and block for its RP-ACK (bounded by
// SMS_ACK_TIMEOUT_S). Returns: 1 = acked, 0 = timeout, 2 = RP/CP-ERROR, -1 = send failed. Touches no queue.
int nas::sms_deliver_one(nas* dest, uint64_t imsi, const queued_sms_t& job)
{
  srslog::basic_logger& logger = srslog::fetch_basic_logger("NAS");
  uint8_t               used_ti;
  uint8_t               used_mr;
  {
    std::lock_guard<std::mutex> lock(m_sms_mutex);
    used_ti         = dest->m_sms_cp_ti;
    used_mr         = dest->m_sms_rp_mr;
    m_sms_ack_imsi  = imsi;
    m_sms_ack_mr    = used_mr;
    m_sms_ack_state = 0;
  }

  bool sent;
  if (job.kind == 1) {
    srsran::console("SMS deliver: -> IMSI %015" PRIu64 " (TI=%d RP-MR=%d) STATUS-REPORT TP-MR=%d ST=0x%02x\n",
                    imsi, used_ti, used_mr, job.rep_mr, job.st);
    logger.info("SMS deliver: -> IMSI %015" PRIu64 " (TI=%d RP-MR=%d) sending STATUS-REPORT", imsi, used_ti, used_mr);
    sent = dest->send_mt_status_report(job.rep_mr, job.sender_msisdn, "1234", job.scts, job.dt, job.st);
  } else {
    srsran::console("SMS deliver: -> IMSI %015" PRIu64 " (TI=%d RP-MR=%d) from %s: \"%s\"\n",
                    imsi, used_ti, used_mr, job.sender_msisdn.c_str(), job.text.c_str());
    logger.info("SMS deliver: -> IMSI %015" PRIu64 " (TI=%d RP-MR=%d) sending", imsi, used_ti, used_mr);
    sent = dest->send_mt_sms(job.text, job.sender_msisdn, "1234", job.scts);
  }

  int result;
  {
    std::unique_lock<std::mutex> lock(m_sms_mutex);
    if (!sent) {
      result = -1;
    } else {
      m_sms_ack_cv.wait_for(lock, std::chrono::seconds(SMS_ACK_TIMEOUT_S),
                            [] { return m_sms_ack_state != 0; });
      result = (m_sms_ack_state == 1) ? 1 : (m_sms_ack_state == 2 ? 2 : 0);
    }
    m_sms_ack_imsi = 0; // stop expecting
  }
  const char* status = (result == 1) ? "yes" : (result == 2 ? "RP/CP-ERROR" : (result == -1 ? "send-failed" : "timeout"));
  srsran::console("SMS deliver: <- IMSI %015" PRIu64 " (TI=%d RP-MR=%d) ACK=%s\n", imsi, used_ti, used_mr, status);
  logger.info("SMS deliver: <- IMSI %015" PRIu64 " (TI=%d RP-MR=%d) result=%d", imsi, used_ti, used_mr, result);
  return result;
}

// The single SMSC delivery engine. Runs on its own thread so it can BLOCK waiting for each RP-ACK
// without stalling the S1AP RX thread (which is what delivers those acks). Strictly sequential and
// rate-limited. Two sources, outbox first:
//   1) transient outbox  -> immediate deliver-now (best-effort, bounded retries, never persisted)
//   2) persistent queue   -> store-and-forward drain for attached UEs, gated by per-attach budget,
//                            removed only after ACK, dropped after SMS_MAX_ATTEMPTS failures.
void nas::sms_delivery_worker()
{
  srslog::basic_logger& logger = srslog::fetch_basic_logger("NAS");

  while (true) {
    // ---- 1) Immediate deliver-now outbox has priority ----
    queued_sms_t ob;
    bool         have_ob = false;
    {
      std::lock_guard<std::mutex> lock(m_sms_mutex);
      if (!m_sms_outbox.empty()) {
        ob      = m_sms_outbox.front();
        m_sms_outbox.pop_front();
        have_ob = true;
      }
    }
    if (have_ob) {
      nas* dest = s1ap::get_instance()->find_nas_ctx_from_imsi(ob.imsi);
      int  r    = (dest != nullptr && dest->m_ecm_ctx.mme_ue_s1ap_id != 0)
                      ? sms_deliver_one(dest, ob.imsi, ob)
                      : -1;
      bool report_success = false, report_failure = false;
      if (r == 1) {
        report_success = (ob.kind == 0 && ob.srr); // recipient's RP-ACK confirms delivery
      } else {
        ob.attempts++;
        if (ob.attempts < SMS_MAX_ATTEMPTS) {
          std::lock_guard<std::mutex> lock(m_sms_mutex);
          m_sms_outbox.push_back(ob); // best-effort retry later
        } else {
          logger.warning("SMS deliver-now: IMSI %015" PRIu64 " undelivered after %d tries -- dropped",
                         ob.imsi, ob.attempts);
          srsran::console("SMS deliver-now: IMSI %015" PRIu64 " undelivered after %d tries -- DROPPED\n",
                          ob.imsi, ob.attempts);
          report_failure = (ob.kind == 0 && ob.srr);
        }
      }
      if (report_success) {
        sms_emit_report(ob, ob.imsi, 0x00); // TP-ST 0x00 = delivered
      } else if (report_failure) {
        sms_emit_report(ob, ob.imsi, 0x40); // TP-ST 0x40 = permanent error
      }
      // Rate limit; on failure back off a little longer so a stale outbox item can't spin.
      std::unique_lock<std::mutex> lock(m_sms_mutex);
      m_sms_work_cv.wait_for(lock, std::chrono::milliseconds(r == 1 ? SMS_DRAIN_GAP_MS : 2000));
      continue;
    }

    // ---- 2) Persistent store-and-forward queue, gated by per-attach budget ----
    std::vector<uint64_t> imsis;
    {
      std::lock_guard<std::mutex> lock(m_sms_mutex);
      for (std::map<uint64_t, std::vector<queued_sms_t> >::iterator it = m_sms_queue.begin();
           it != m_sms_queue.end(); ++it) {
        if (!it->second.empty()) {
          imsis.push_back(it->first);
        }
      }
    }
    uint64_t target = 0;
    nas*     dest   = nullptr;
    for (size_t i = 0; i < imsis.size(); i++) {
      nas* d = s1ap::get_instance()->find_nas_ctx_from_imsi(imsis[i]);
      if (d == nullptr || d->m_ecm_ctx.mme_ue_s1ap_id == 0) {
        continue; // not attached
      }
      std::lock_guard<std::mutex> lock(m_sms_mutex);
      std::map<uint64_t, int>::iterator bit = m_sms_attach_budget.find(imsis[i]);
      if (bit == m_sms_attach_budget.end() || bit->second <= 0) {
        continue; // this attach's delivery budget is spent; wait for next attach
      }
      target = imsis[i];
      dest   = d;
      break;
    }

    if (target == 0) {
      std::unique_lock<std::mutex> lock(m_sms_mutex);
      m_sms_work_cv.wait_for(lock, std::chrono::seconds(3));
      continue;
    }

    // Take the head message and consume one unit of budget up-front (bounds work per attach).
    queued_sms_t msg;
    bool         have_msg = false;
    {
      std::lock_guard<std::mutex> lock(m_sms_mutex);
      std::map<uint64_t, std::vector<queued_sms_t> >::iterator it = m_sms_queue.find(target);
      if (it != m_sms_queue.end() && !it->second.empty()) {
        msg      = it->second.front();
        have_msg = true;
      }
      if (m_sms_attach_budget.count(target)) {
        m_sms_attach_budget[target]--;
      }
    }
    if (!have_msg) {
      continue;
    }

    int r = sms_deliver_one(dest, target, msg);

    bool         report_success = false, report_failure = false;
    queued_sms_t delivered_copy;
    {
      std::lock_guard<std::mutex> lock(m_sms_mutex);
      std::map<uint64_t, std::vector<queued_sms_t> >::iterator it = m_sms_queue.find(target);
      if (it != m_sms_queue.end() && !it->second.empty()) {
        if (r == 1) {
          delivered_copy = it->second.front();
          it->second.erase(it->second.begin()); // remove only after ACK
          logger.info("SMS deliver: IMSI %015" PRIu64 " delivered & removed (%zu remain)", target,
                      it->second.size());
          report_success = (delivered_copy.kind == 0 && delivered_copy.srr);
        } else {
          it->second.front().attempts++; // retry counter lives on the message
          if (it->second.front().attempts >= SMS_MAX_ATTEMPTS) {
            delivered_copy = it->second.front();
            logger.warning("SMS deliver: IMSI %015" PRIu64 " message DROPPED after %d attempts", target,
                           it->second.front().attempts);
            srsran::console("SMS deliver: IMSI %015" PRIu64 " message DROPPED after %d attempts\n", target,
                            it->second.front().attempts);
            it->second.erase(it->second.begin());
            report_failure = (delivered_copy.kind == 0 && delivered_copy.srr);
          }
        }
        if (it->second.empty()) {
          m_sms_queue.erase(it);
          m_sms_attach_budget.erase(target);
        }
        persist_sms_queue();
      }
    }

    // Emit the delivery report outside the queue lock (sms_emit_report re-locks via sms_enqueue).
    if (report_success) {
      sms_emit_report(delivered_copy, target, 0x00); // TP-ST 0x00 = delivered
    } else if (report_failure) {
      sms_emit_report(delivered_copy, target, 0x40); // TP-ST 0x40 = permanent error
    }

    // Rate limit between deliveries; extra backoff after a failure.
    std::unique_lock<std::mutex> lock(m_sms_mutex);
    m_sms_work_cv.wait_for(lock, std::chrono::milliseconds(r == 1 ? SMS_DRAIN_GAP_MS
                                                                  : SMS_RETRY_BACKOFF_S * 1000));
  }
}

void nas::start_sms_listener()
{
  load_sms_routing();
  load_sms_queue();
  std::thread(nas::sms_delivery_worker).detach(); // single SMSC engine (sequential, ack-driven)
  std::thread(nas::sms_listener_thread).detach();  // network-originated FIFO trigger (SRSEPC_SMS_FIFO)
}

// Parse and dispatch one FIFO command line: "<IMSI> <message text>".
static void nas_handle_fifo_line(std::string line)
{
  while (!line.empty() && (line.back() == '\n' || line.back() == '\r' || line.back() == ' ')) {
    line.pop_back();
  }
  if (line.empty()) {
    return; // never treat an empty line as a message
  }
  size_t sp = line.find(' ');
  if (sp == std::string::npos) {
    srsran::console("SMS: bad input, expected '<IMSI> <text>'\n");
    return;
  }
  std::string imsi_str = line.substr(0, sp);
  std::string text     = line.substr(sp + 1);
  uint64_t    imsi     = strtoull(imsi_str.c_str(), nullptr, 10);
  if (imsi == 0 || text.empty()) {
    srsran::console("SMS: bad FIFO command (IMSI '%s')\n", imsi_str.c_str());
    return;
  }
  // Network-originated trigger. Route through the same deliver-or-queue path as MO SMS:
  // deliver now if the IMSI is attached, otherwise store-and-forward until it next attaches.
  // Sender "HamakTel" -> alphanumeric TP-OA (see build_sms_cpdata); the phone shows the network name.
  srsran::console("SMS FIFO trigger: network -> IMSI %s: \"%s\"\n", imsi_str.c_str(), text.c_str());
  nas::deliver_or_queue(imsi, "HamakTel", text, (uint64_t)time(NULL));
}

void nas::sms_listener_thread()
{
  const char* path = sms_env_path("SRSEPC_SMS_FIFO", "/tmp/srsepc_sms");

  // Ensure the path is genuinely a FIFO. A stale REGULAR file here is the classic spin bug: open()
  // returns immediately and read() re-reads the same bytes every loop (mkfifo would fail EEXIST and
  // leave the regular file in place). Remove any non-FIFO node and (re)create the FIFO.
  struct stat st;
  if (stat(path, &st) == 0 && !S_ISFIFO(st.st_mode)) {
    unlink(path);
  }
  if (mkfifo(path, 0666) != 0 && errno != EEXIST) {
    srsran::console("SMS: cannot create FIFO %s (errno %d)\n", path, errno);
    return;
  }

  // Open O_RDWR so this process always holds a writer. read() then BLOCKS on an empty pipe instead
  // of returning EOF (0) in a tight loop when the last external writer (echo) closes.
  int fd = open(path, O_RDWR);
  if (fd < 0) {
    srsran::console("SMS: cannot open FIFO %s (errno %d)\n", path, errno);
    return;
  }
  srsran::console("SMS: listener ready -- send with:  echo \"<IMSI> <message>\" > %s\n", path);

  char buf[512];
  while (true) {
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) {
      // With our own writer held open, read() blocks and only returns <=0 on error/interrupt.
      // Never process a zero-length read as a message; pause briefly to avoid a busy loop.
      if (n < 0 && errno == EINTR) {
        continue;
      }
      usleep(100000);
      continue;
    }
    buf[n] = '\0';
    // A single write may batch multiple newline-separated commands; process each line exactly once.
    std::string chunk(buf, (size_t)n);
    size_t      start = 0;
    while (start < chunk.size()) {
      size_t nl = chunk.find('\n', start);
      if (nl == std::string::npos) {
        nas_handle_fifo_line(chunk.substr(start));
        break;
      }
      nas_handle_fifo_line(chunk.substr(start, nl - start));
      start = nl + 1;
    }
  }
}

bool nas::pack_attach_accept(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Attach Accept");

  LIBLTE_MME_ATTACH_ACCEPT_MSG_STRUCT                               attach_accept;
  LIBLTE_MME_ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST_MSG_STRUCT act_def_eps_bearer_context_req;

  // Get decimal MCC and MNC
  uint32_t mcc = 0;
  mcc += 0x000F & m_mcc;
  mcc += 10 * ((0x00F0 & m_mcc) >> 4);
  mcc += 100 * ((0x0F00 & m_mcc) >> 8);

  uint32_t mnc = 0;
  if (0xFF00 == (m_mnc & 0xFF00)) {
    // Two digit MNC
    mnc += 0x000F & m_mnc;
    mnc += 10 * ((0x00F0 & m_mnc) >> 4);
  } else {
    // Three digit MNC
    mnc += 0x000F & m_mnc;
    mnc += 10 * ((0x00F0 & m_mnc) >> 4);
    mnc += 100 * ((0x0F00 & m_mnc) >> 8);
  }

  // Attach accept
  attach_accept.eps_attach_result = m_emm_ctx.attach_type;

  // TODO: Set t3412 from config
  attach_accept.t3412.unit  = LIBLTE_MME_GPRS_TIMER_UNIT_1_MINUTE; // GPRS 1 minute unit
  attach_accept.t3412.value = 30;                                  // 30 minute periodic timer

  attach_accept.tai_list.N_tais     = 1;
  attach_accept.tai_list.tai[0].mcc = mcc;
  attach_accept.tai_list.tai[0].mnc = mnc;
  attach_accept.tai_list.tai[0].tac = m_tac;

  m_logger.info("Attach Accept -- MCC 0x%x, MNC 0x%x", m_mcc, m_mnc);

  // Allocate a GUTI ot the UE
  attach_accept.guti_present           = true;
  attach_accept.guti.type_of_id        = 6; // 110 -> GUTI
  attach_accept.guti.guti.mcc          = mcc;
  attach_accept.guti.guti.mnc          = mnc;
  attach_accept.guti.guti.mme_group_id = m_mme_group;
  attach_accept.guti.guti.mme_code     = m_mme_code;
  attach_accept.guti.guti.m_tmsi       = m_s1ap->allocate_m_tmsi(m_emm_ctx.imsi);
  m_logger.debug("Allocated GUTI: MCC %d, MNC %d, MME Group Id %d, MME Code 0x%x, M-TMSI 0x%x",
                 attach_accept.guti.guti.mcc,
                 attach_accept.guti.guti.mnc,
                 attach_accept.guti.guti.mme_group_id,
                 attach_accept.guti.guti.mme_code,
                 attach_accept.guti.guti.m_tmsi);

  memcpy(&m_sec_ctx.guti, &attach_accept.guti, sizeof(LIBLTE_MME_EPS_MOBILE_ID_GUTI_STRUCT));

  // Set up LAI for combined EPS/IMSI attach
  attach_accept.lai_present = true;
  attach_accept.lai.mcc     = mcc;
  attach_accept.lai.mnc     = mnc;
  attach_accept.lai.lac     = m_lac;

  attach_accept.ms_id_present    = true;
  attach_accept.ms_id.type_of_id = LIBLTE_MME_MOBILE_ID_TYPE_TMSI;
  attach_accept.ms_id.tmsi       = attach_accept.guti.guti.m_tmsi;

  // Make sure all unused options are set to false
  attach_accept.emm_cause_present                   = false;
  attach_accept.t3402_present                       = false;
  attach_accept.t3423_present                       = false;
  attach_accept.equivalent_plmns_present            = false;
  attach_accept.emerg_num_list_present              = false;
  attach_accept.eps_network_feature_support_present = false;
  attach_accept.additional_update_result_present    = false;
  attach_accept.t3412_ext_present                   = false;

  // Set activate default eps bearer (esm_ms)
  // Set pdn_addr
  act_def_eps_bearer_context_req.pdn_addr.pdn_type = LIBLTE_MME_PDN_TYPE_IPV4;
  memcpy(act_def_eps_bearer_context_req.pdn_addr.addr, &m_emm_ctx.ue_ip.s_addr, 4);
  // Set eps bearer id
  act_def_eps_bearer_context_req.eps_bearer_id          = 5;
  act_def_eps_bearer_context_req.transaction_id_present = false;
  // set eps_qos
  act_def_eps_bearer_context_req.eps_qos.qci            = m_esm_ctx[5].qci;
  act_def_eps_bearer_context_req.eps_qos.br_present     = false;
  act_def_eps_bearer_context_req.eps_qos.br_ext_present = false;

  // set apn
  strncpy(act_def_eps_bearer_context_req.apn.apn, m_apn.c_str(), LIBLTE_STRING_LEN - 1);
  act_def_eps_bearer_context_req.proc_transaction_id = m_emm_ctx.procedure_transaction_id; // TODO

  // Set DNS server
  act_def_eps_bearer_context_req.protocol_cnfg_opts_present    = true;
  act_def_eps_bearer_context_req.protocol_cnfg_opts.N_opts     = 1;
  act_def_eps_bearer_context_req.protocol_cnfg_opts.opt[0].id  = 0x0d;
  act_def_eps_bearer_context_req.protocol_cnfg_opts.opt[0].len = 4;

  struct sockaddr_in dns_addr;
  if (inet_pton(AF_INET, m_dns.c_str(), &(dns_addr.sin_addr)) != 1) {
    m_logger.error("Invalid m_dns: %s", m_dns.c_str());
    srsran::console("Invalid m_dns: %s\n", m_dns.c_str());
    perror("inet_pton");
    return false;
  }
  memcpy(act_def_eps_bearer_context_req.protocol_cnfg_opts.opt[0].contents, &dns_addr.sin_addr.s_addr, 4);

  // Make sure all unused options are set to false
  act_def_eps_bearer_context_req.negotiated_qos_present    = false;
  act_def_eps_bearer_context_req.llc_sapi_present          = false;
  act_def_eps_bearer_context_req.radio_prio_present        = false;
  act_def_eps_bearer_context_req.packet_flow_id_present    = false;
  act_def_eps_bearer_context_req.apn_ambr_present          = false;
  act_def_eps_bearer_context_req.esm_cause_present         = false;
  act_def_eps_bearer_context_req.connectivity_type_present = false;

  uint8_t sec_hdr_type = 2;
  m_sec_ctx.dl_nas_count++;
  liblte_mme_pack_activate_default_eps_bearer_context_request_msg(&act_def_eps_bearer_context_req,
                                                                  &attach_accept.esm_msg);
  liblte_mme_pack_attach_accept_msg(
      &attach_accept, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);

  // Encrypt NAS message
  cipher_encrypt(nas_buffer);

  // Integrity protect NAS message
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  // Log attach accept info
  m_logger.info("Packed Attach Accept");
  return true;
}

bool nas::pack_identity_request(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing Identity Request");

  LIBLTE_MME_ID_REQUEST_MSG_STRUCT id_req;
  id_req.id_type        = LIBLTE_MME_EPS_MOBILE_ID_TYPE_IMSI;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_identity_request_msg(&id_req, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Identity Request");
    srsran::console("Error packing Identity Request\n");
    return false;
  }
  return true;
}

bool nas::pack_emm_information(srsran::byte_buffer_t* nas_buffer)
{
  m_logger.info("Packing EMM Information");

  LIBLTE_MME_EMM_INFORMATION_MSG_STRUCT emm_info;
  emm_info.full_net_name_present = true;
  memccpy(emm_info.full_net_name.name, m_full_net_name.c_str(), 0, LIBLTE_STRING_LEN);
  emm_info.full_net_name.add_ci   = LIBLTE_MME_ADD_CI_DONT_ADD;
  emm_info.short_net_name_present = true;
  memccpy(emm_info.short_net_name.name, m_short_net_name.c_str(), 0, LIBLTE_STRING_LEN);
  emm_info.short_net_name.add_ci = LIBLTE_MME_ADD_CI_DONT_ADD;

  emm_info.local_time_zone_present         = false;
  emm_info.utc_and_local_time_zone_present = false;
  emm_info.net_dst_present                 = false;

  time_t    now;
  struct tm broken_down_time;
  if ((time(&now) != -1) && (gmtime_r(&now, &broken_down_time) != NULL)) {
    emm_info.utc_and_local_time_zone.year    = broken_down_time.tm_year + 1900;
    emm_info.utc_and_local_time_zone.month   = broken_down_time.tm_mon + 1;
    emm_info.utc_and_local_time_zone.day     = broken_down_time.tm_mday;
    emm_info.utc_and_local_time_zone.hour    = broken_down_time.tm_hour;
    emm_info.utc_and_local_time_zone.minute  = broken_down_time.tm_min;
    emm_info.utc_and_local_time_zone.second  = broken_down_time.tm_sec;
    emm_info.utc_and_local_time_zone.tz      = 0;
    emm_info.utc_and_local_time_zone_present = true;
  } else {
    m_logger.error("Error getting current time: %s", strerror(errno));
  }

  uint8_t sec_hdr_type = LIBLTE_MME_SECURITY_HDR_TYPE_INTEGRITY_AND_CIPHERED;
  m_sec_ctx.dl_nas_count++;
  LIBLTE_ERROR_ENUM err = liblte_mme_pack_emm_information_msg(
      &emm_info, sec_hdr_type, m_sec_ctx.dl_nas_count, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing EMM Information");
    srsran::console("Error packing EMM Information\n");
    return false;
  }

  // Encrypt NAS message
  cipher_encrypt(nas_buffer);

  // Integrity protect NAS message
  uint8_t mac[4];
  integrity_generate(nas_buffer, mac);
  memcpy(&nas_buffer->msg[1], mac, 4);

  m_logger.info("Packed UE EMM information");
  return true;
}

bool nas::pack_service_reject(srsran::byte_buffer_t* nas_buffer, uint8_t emm_cause)
{
  LIBLTE_MME_SERVICE_REJECT_MSG_STRUCT service_rej;
  service_rej.t3442_present = true;
  service_rej.t3442.unit    = LIBLTE_MME_GPRS_TIMER_DEACTIVATED;
  service_rej.t3442.value   = 0;
  service_rej.t3446_present = true;
  service_rej.t3446         = 0;
  service_rej.emm_cause     = emm_cause;

  LIBLTE_ERROR_ENUM err = liblte_mme_pack_service_reject_msg(
      &service_rej, LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS, 0, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Service Reject");
    srsran::console("Error packing Service Reject\n");
    return false;
  }
  return true;
}

bool nas::pack_tracking_area_update_reject(srsran::byte_buffer_t* nas_buffer, uint8_t emm_cause)
{
  LIBLTE_MME_TRACKING_AREA_UPDATE_REJECT_MSG_STRUCT tau_rej;
  tau_rej.t3446_present = false;
  tau_rej.t3446         = 0;
  tau_rej.emm_cause     = emm_cause;

  if (emm_cause == LIBLTE_MME_EMM_CAUSE_CONGESTION) {
    // Standard would want T3446 set in this case
    m_logger.error("Tracking Area Update Reject EMM Cause set to \"CONGESTION\", but back-off timer not set.");
  }

  LIBLTE_ERROR_ENUM err = liblte_mme_pack_tracking_area_update_reject_msg(
      &tau_rej, LIBLTE_MME_SECURITY_HDR_TYPE_PLAIN_NAS, 0, (LIBLTE_BYTE_MSG_STRUCT*)nas_buffer);
  if (err != LIBLTE_SUCCESS) {
    m_logger.error("Error packing Tracking Area Update Reject");
    srsran::console("Error packing Tracking Area Update Reject\n");
    return false;
  }
  return true;
}

/************************
 *
 * Security Functions
 *
 ************************/
bool nas::short_integrity_check(srsran::byte_buffer_t* pdu)
{
  uint8_t  exp_mac[4] = {0x00, 0x00, 0x00, 0x00};
  uint8_t* mac        = &pdu->msg[2];
  int      i;

  if (pdu->N_bytes < 4) {
    m_logger.warning("NAS message to short for short integrity check (pdu len: %d)", pdu->N_bytes);
    return false;
  }

  uint32_t estimated_count = (m_sec_ctx.ul_nas_count & 0xffffffe0) | (pdu->msg[1] & 0x1f);

  switch (m_sec_ctx.integ_algo) {
    case srsran::INTEGRITY_ALGORITHM_ID_EIA0:
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA1:
      srsran::security_128_eia1(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[0],
                                2,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA2:
      srsran::security_128_eia2(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[0],
                                2,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA3:
      srsran::security_128_eia3(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[0],
                                2,
                                &exp_mac[0]);
      break;
    default:
      break;
  }

  // Check if expected mac equals the sent mac
  for (i = 0; i < 2; i++) {
    if (exp_mac[i + 2] != mac[i]) {
      m_logger.warning("Short integrity check failure. Local: count=%d, [%02x %02x %02x %02x], "
                       "Received: count=%d, [%02x %02x]",
                       estimated_count,
                       exp_mac[0],
                       exp_mac[1],
                       exp_mac[2],
                       exp_mac[3],
                       pdu->msg[1] & 0x1F,
                       mac[0],
                       mac[1]);
      return false;
    }
  }

  m_logger.info("Integrity check ok. Local: count=%d, Received: count=%d", m_sec_ctx.ul_nas_count, pdu->msg[1] & 0x1F);
  m_sec_ctx.ul_nas_count = estimated_count;
  return true;
}

bool nas::integrity_check(srsran::byte_buffer_t* pdu, bool warn_failure)
{
  uint8_t        exp_mac[4] = {};
  const uint8_t* mac        = &pdu->msg[1];

  uint32_t estimated_count = (m_sec_ctx.ul_nas_count & 0xffffff00) | (pdu->msg[5] & 0xff);

  switch (m_sec_ctx.integ_algo) {
    case srsran::INTEGRITY_ALGORITHM_ID_EIA0:
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA1:
      srsran::security_128_eia1(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA2:
      srsran::security_128_eia2(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                &exp_mac[0]);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA3:
      srsran::security_128_eia3(&m_sec_ctx.k_nas_int[16],
                                estimated_count,
                                0,
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                &exp_mac[0]);
      break;
    default:
      break;
  }
  // Check if expected mac equals the sent mac
  for (int i = 0; i < 4; i++) {
    if (exp_mac[i] != mac[i]) {
      srslog::log_channel& channel = warn_failure ? m_logger.warning : m_logger.info;
      channel("Integrity check failure. Algorithm=EIA%d", (int)m_sec_ctx.integ_algo);
      channel("UL Local: est_count=%d, old_count=%d, MAC=[%02x %02x %02x %02x], "
              "Received: UL count=%d, MAC=[%02x %02x %02x %02x]",
              estimated_count,
              m_sec_ctx.ul_nas_count,
              exp_mac[0],
              exp_mac[1],
              exp_mac[2],
              exp_mac[3],
              pdu->msg[5],
              mac[0],
              mac[1],
              mac[2],
              mac[3]);
      return false;
    }
  }
  m_logger.info("Integrity check ok. Local: count=%d, Received: count=%d", estimated_count, pdu->msg[5]);
  m_sec_ctx.ul_nas_count = estimated_count;

  return true;
}

void nas::integrity_generate(srsran::byte_buffer_t* pdu, uint8_t* mac)
{
  switch (m_sec_ctx.integ_algo) {
    case srsran::INTEGRITY_ALGORITHM_ID_EIA0:
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA1:
      srsran::security_128_eia1(&m_sec_ctx.k_nas_int[16],
                                m_sec_ctx.dl_nas_count,
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                mac);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA2:
      srsran::security_128_eia2(&m_sec_ctx.k_nas_int[16],
                                m_sec_ctx.dl_nas_count,
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                mac);
      break;
    case srsran::INTEGRITY_ALGORITHM_ID_128_EIA3:
      srsran::security_128_eia3(&m_sec_ctx.k_nas_int[16],
                                m_sec_ctx.dl_nas_count,
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[5],
                                pdu->N_bytes - 5,
                                mac);
      break;
    default:
      break;
  }
  m_logger.debug("Generating MAC with inputs: Algorithm %s, DL COUNT %d",
                 srsran::integrity_algorithm_id_text[m_sec_ctx.integ_algo],
                 m_sec_ctx.dl_nas_count);
}

void nas::cipher_decrypt(srsran::byte_buffer_t* pdu)
{
  srsran::byte_buffer_t tmp_pdu;
  switch (m_sec_ctx.cipher_algo) {
    case srsran::CIPHERING_ALGORITHM_ID_EEA0:
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA1:
      srsran::security_128_eea1(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &tmp_pdu.msg[6]);
      memcpy(&pdu->msg[6], &tmp_pdu.msg[6], pdu->N_bytes - 6);
      m_logger.debug(tmp_pdu.msg, pdu->N_bytes, "Decrypted");
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA2:
      srsran::security_128_eea2(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &tmp_pdu.msg[6]);
      m_logger.debug(tmp_pdu.msg, pdu->N_bytes, "Decrypted");
      memcpy(&pdu->msg[6], &tmp_pdu.msg[6], pdu->N_bytes - 6);
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA3:
      srsran::security_128_eea3(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_UPLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &tmp_pdu.msg[6]);
      m_logger.debug(tmp_pdu.msg, pdu->N_bytes, "Decrypted");
      memcpy(&pdu->msg[6], &tmp_pdu.msg[6], pdu->N_bytes - 6);
      break;
    default:
      m_logger.error("Ciphering algorithms not known");
      break;
  }
}

void nas::cipher_encrypt(srsran::byte_buffer_t* pdu)
{
  srsran::byte_buffer_t pdu_tmp;
  switch (m_sec_ctx.cipher_algo) {
    case srsran::CIPHERING_ALGORITHM_ID_EEA0:
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA1:
      srsran::security_128_eea1(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &pdu_tmp.msg[6]);
      memcpy(&pdu->msg[6], &pdu_tmp.msg[6], pdu->N_bytes - 6);
      m_logger.debug(pdu_tmp.msg, pdu->N_bytes, "Encrypted");
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA2:
      srsran::security_128_eea2(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &pdu_tmp.msg[6]);
      memcpy(&pdu->msg[6], &pdu_tmp.msg[6], pdu->N_bytes - 6);
      m_logger.debug(pdu_tmp.msg, pdu->N_bytes, "Encrypted");
      break;
    case srsran::CIPHERING_ALGORITHM_ID_128_EEA3:
      srsran::security_128_eea3(&m_sec_ctx.k_nas_enc[16],
                                pdu->msg[5],
                                0, // Bearer always 0 for NAS
                                srsran::SECURITY_DIRECTION_DOWNLINK,
                                &pdu->msg[6],
                                pdu->N_bytes - 6,
                                &pdu_tmp.msg[6]);
      memcpy(&pdu->msg[6], &pdu_tmp.msg[6], pdu->N_bytes - 6);
      m_logger.debug(pdu_tmp.msg, pdu->N_bytes, "Encrypted");
      break;
    default:
      m_logger.error("Ciphering algorithm not known");
      break;
  }
}

/**************************
 *
 * Timer related functions
 *
 **************************/
bool nas::start_timer(enum nas_timer_type type)
{
  m_logger.debug("Starting NAS timer");
  bool err = false;
  switch (type) {
    case T_3413:
      err = start_t3413();
      break;
    default:
      m_logger.error("Invalid timer type");
  }
  return err;
}

bool nas::expire_timer(enum nas_timer_type type)
{
  m_logger.debug("NAS timer expired");
  bool err = false;
  switch (type) {
    case T_3413:
      err = expire_t3413();
      break;
    default:
      m_logger.error("Invalid timer type");
  }
  return err;
}

// T3413 -> Paging timer
bool nas::start_t3413()
{
  m_logger.info("Starting T3413 Timer: Timeout value %d", m_t3413);
  if (m_emm_ctx.state != EMM_STATE_REGISTERED) {
    m_logger.error("EMM invalid status to start T3413");
    return false;
  }

  int fdt = timerfd_create(CLOCK_MONOTONIC, 0);
  if (fdt < 0) {
    m_logger.error("Error creating timer. %s", strerror(errno));
    return false;
  }
  struct itimerspec t_value;
  t_value.it_value.tv_sec     = m_t3413;
  t_value.it_value.tv_nsec    = 0;
  t_value.it_interval.tv_sec  = 0;
  t_value.it_interval.tv_nsec = 0;

  if (timerfd_settime(fdt, 0, &t_value, NULL) == -1) {
    m_logger.error("Could not set timer");
    close(fdt);
    return false;
  }

  m_mme->add_nas_timer(fdt, T_3413, m_emm_ctx.imsi); // TODO timers without IMSI?
  return true;
}

bool nas::expire_t3413()
{
  m_logger.info("T3413 expired -- Could not page the ue.");
  srsran::console("T3413 expired -- Could not page the ue.\n");
  if (m_emm_ctx.state != EMM_STATE_REGISTERED) {
    m_logger.error("EMM invalid status upon T3413 expiration");
    return false;
  }
  // Send Paging Failure to the SPGW
  m_gtpc->send_downlink_data_notification_failure_indication(m_emm_ctx.imsi,
                                                             srsran::GTPC_CAUSE_VALUE_UE_NOT_RESPONDING);
  return true;
}

} // namespace srsepc
