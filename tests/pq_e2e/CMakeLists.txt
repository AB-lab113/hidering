# HIDERING Phase 5 — regtest helper of tests/pq_e2e (P3-CRIT-1 / P3-HAUT-1 cases). Test only:
# it is never installed and never shipped in a release.
monero_add_minimal_executable(hrg_pq_spend_tool pq_spend_tool.cpp)
target_link_libraries(hrg_pq_spend_tool
  PRIVATE
    wallet
    cryptonote_core
    rpc_base
    version
    epee
    device
    ${Boost_CHRONO_LIBRARY}
    ${Boost_FILESYSTEM_LIBRARY}
    ${Boost_THREAD_LIBRARY}
    ${Boost_SYSTEM_LIBRARY}
    ${CMAKE_THREAD_LIBS_INIT}
    ${EXTRA_LIBRARIES})
set_property(TARGET hrg_pq_spend_tool PROPERTY FOLDER "tests")
