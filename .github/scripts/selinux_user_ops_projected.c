/* Injected inside CONFIG_KSU_SUSFS before security_compute_sid.
 * Projects the remaining selinuxfs user-query operations (/validatetrans,
 * /create, /relabel, /member, /user) onto the immutable backup snapshot
 * while keeping all SID allocation in the single live sidtab.
 */
static noinline int security_compute_validatetrans_user_projected(
	struct selinux_policy *live, struct selinux_policy *snapshot,
	u32 oldsid, u32 newsid, u32 tasksid, u16 orig_tclass)
{
	struct policydb *db = &snapshot->policydb;
	struct sidtab *sidtab = live->sidtab;
	struct sidtab_entry *oentry, *nentry, *tentry;
	struct class_datum *tclass_datum;
	struct constraint_node *constraint;
	struct context oproj, nproj, tproj;
	struct context *octxt, *nctxt, *tctxt;
	bool ids_compat;
	int rc = 0;

	oentry = sidtab_search_entry(sidtab, oldsid);
	if (!oentry)
		return -EINVAL;
	nentry = sidtab_search_entry(sidtab, newsid);
	if (!nentry)
		return -EINVAL;
	tentry = sidtab_search_entry(sidtab, tasksid);
	if (!tentry)
		return -EINVAL;

	ids_compat = security_user_ids_compatible(live, snapshot);
	if (ids_compat) {
		if (!orig_tclass || orig_tclass > db->p_classes.nprim)
			return -EINVAL;
		tclass_datum = db->class_val_to_struct[orig_tclass - 1];
		if (!tclass_datum)
			return -EINVAL;
		octxt = &oentry->context;
		nctxt = &nentry->context;
		tctxt = &tentry->context;
		if (!security_user_context_valid(db, octxt) ||
		    !security_user_context_valid(db, nctxt) ||
		    !security_user_context_valid(db, tctxt))
			return -EINVAL;
	} else {
		const char *cname;

		if (!orig_tclass || orig_tclass > live->policydb.p_classes.nprim)
			return -EINVAL;
		cname = sym_name(&live->policydb, SYM_CLASSES, orig_tclass - 1);
		if (!cname)
			return -EINVAL;
		tclass_datum = symtab_search(&db->p_classes, cname);
		if (!tclass_datum)
			return -EINVAL;
		if (security_project_context(live, snapshot, &oentry->context, &oproj))
			return -EINVAL;
		if (security_project_context(live, snapshot, &nentry->context, &nproj)) {
			context_destroy(&oproj);
			return -EINVAL;
		}
		if (security_project_context(live, snapshot, &tentry->context, &tproj)) {
			context_destroy(&nproj);
			context_destroy(&oproj);
			return -EINVAL;
		}
		octxt = &oproj;
		nctxt = &nproj;
		tctxt = &tproj;
	}

	constraint = tclass_datum->validatetrans;
	while (constraint) {
		if (!constraint_expr_eval(db, octxt, nctxt, tctxt, constraint->expr)) {
			rc = -EPERM;
			break;
		}
		constraint = constraint->next;
	}

	if (!ids_compat) {
		context_destroy(&tproj);
		context_destroy(&nproj);
		context_destroy(&oproj);
	}
	return rc;
}

static noinline int security_compute_sid_user_projected(
	struct selinux_policy *live, struct selinux_policy *snapshot,
	u32 ssid, u32 tsid, u16 orig_tclass, u16 specified,
	const char *objname, u32 *out_sid)
{
	struct policydb *db = &snapshot->policydb;
	struct sidtab *sidtab = live->sidtab;
	struct sidtab_entry *sentry, *tentry;
	struct class_datum *cladatum = NULL;
	struct context proj_s, proj_t, newcontext, livecontext;
	struct context *scontext, *tcontext;
	struct avtab_key avkey;
	struct avtab_node *avnode, *node;
	u16 tclass = 0;
	bool ids_compat, sock;
	int rc = 0;

	context_init(&newcontext);
	sentry = sidtab_search_entry(sidtab, ssid);
	if (!sentry)
		return -EINVAL;
	tentry = sidtab_search_entry(sidtab, tsid);
	if (!tentry)
		return -EINVAL;

	ids_compat = security_user_ids_compatible(live, snapshot);
	if (ids_compat) {
		scontext = &sentry->context;
		tcontext = &tentry->context;
		if (!security_user_context_valid(db, scontext) ||
		    !security_user_context_valid(db, tcontext))
			return -EINVAL;
		tclass = orig_tclass;
		if (tclass && tclass <= db->p_classes.nprim)
			cladatum = db->class_val_to_struct[tclass - 1];
	} else {
		if (orig_tclass) {
			const char *cname;

			if (orig_tclass > live->policydb.p_classes.nprim)
				return -EINVAL;
			cname = sym_name(&live->policydb, SYM_CLASSES, orig_tclass - 1);
			if (!cname)
				return -EINVAL;
			cladatum = symtab_search(&db->p_classes, cname);
			if (!cladatum)
				return -EINVAL;
			tclass = cladatum->value;
		}
		if (security_project_context(live, snapshot, &sentry->context, &proj_s))
			return -EINVAL;
		if (security_project_context(live, snapshot, &tentry->context, &proj_t)) {
			context_destroy(&proj_s);
			return -EINVAL;
		}
		scontext = &proj_s;
		tcontext = &proj_t;
	}

	sock = security_is_socket_class(map_class(&live->map, orig_tclass));

	switch (specified) {
	case AVTAB_TRANSITION:
	case AVTAB_CHANGE:
		if (cladatum && cladatum->default_user == DEFAULT_TARGET)
			newcontext.user = tcontext->user;
		else
			newcontext.user = scontext->user;
		break;
	case AVTAB_MEMBER:
		newcontext.user = tcontext->user;
		break;
	}

	if (cladatum && cladatum->default_role == DEFAULT_SOURCE) {
		newcontext.role = scontext->role;
	} else if (cladatum && cladatum->default_role == DEFAULT_TARGET) {
		newcontext.role = tcontext->role;
	} else {
		if ((tclass == db->process_class) || sock)
			newcontext.role = scontext->role;
		else
			newcontext.role = OBJECT_R_VAL;
	}

	if (cladatum && cladatum->default_type == DEFAULT_SOURCE) {
		newcontext.type = scontext->type;
	} else if (cladatum && cladatum->default_type == DEFAULT_TARGET) {
		newcontext.type = tcontext->type;
	} else {
		if ((tclass == db->process_class) || sock)
			newcontext.type = scontext->type;
		else
			newcontext.type = tcontext->type;
	}

	avkey.source_type = scontext->type;
	avkey.target_type = tcontext->type;
	avkey.target_class = tclass;
	avkey.specified = specified;
	avnode = avtab_search_node(&db->te_avtab, &avkey);

	if (!avnode) {
		node = avtab_search_node(&db->te_cond_avtab, &avkey);
		for (; node; node = avtab_search_node_next(node, specified)) {
			if (node->key.specified & AVTAB_ENABLED) {
				avnode = node;
				break;
			}
		}
	}

	if (avnode)
		newcontext.type = avnode->datum.u.data;

	if (objname)
		filename_compute_type(db, &newcontext, scontext->type,
				      tcontext->type, tclass, objname);

	if (specified & AVTAB_TRANSITION) {
		struct role_trans_datum *rtd;
		struct role_trans_key rtk = {
			.role = scontext->role,
			.type = tcontext->type,
			.tclass = tclass,
		};

		rtd = policydb_roletr_search(db, &rtk);
		if (rtd)
			newcontext.role = rtd->new_role;
	}

	rc = mls_compute_sid(db, scontext, tcontext, tclass, specified,
			     &newcontext, sock);
	if (rc)
		goto out;

	if (!policydb_context_isvalid(db, &newcontext)) {
		rc = -EINVAL;
		goto out;
	}

	if (ids_compat) {
		rc = sidtab_context_to_sid(sidtab, &newcontext, out_sid);
	} else {
		rc = security_project_context(snapshot, live, &newcontext, &livecontext);
		if (!rc) {
			rc = sidtab_context_to_sid(sidtab, &livecontext, out_sid);
			context_destroy(&livecontext);
		}
	}

out:
	context_destroy(&newcontext);
	if (!ids_compat) {
		context_destroy(&proj_t);
		context_destroy(&proj_s);
	}
	return rc;
}

/* SPLIT_USER_SIDS */
static noinline int security_get_user_sids_projected(
	struct selinux_policy *snapshot, u32 fromsid, char *username,
	u32 **sids, u32 *nel)
{
	struct selinux_policy *policy;
	struct policydb *db = &snapshot->policydb;
	struct sidtab *sidtab;
	struct context *fromcon, proj_from, *snap_from;
	struct user_datum *user;
	struct role_datum *role;
	struct class_datum *pclass;
	struct perm_datum *tperm;
	struct ebitmap_node *rnode, *tnode;
	u32 *mysids = NULL, *mysids2, sid;
	u32 i, j, mynel, maxnel = SIDS_NEL, transition_bit = 0;
	bool ids_compat;
	int rc;

	if (db->process_class && db->process_class <= db->p_classes.nprim) {
		pclass = db->class_val_to_struct[db->process_class - 1];
		if (pclass) {
			tperm = security_user_find_permission(pclass, "transition");
			if (tperm && tperm->value && tperm->value <= 32)
				transition_bit = 1U << (tperm->value - 1);
		}
	}

	mysids = kcalloc(maxnel, sizeof(*mysids), GFP_KERNEL);
	if (!mysids)
		return -ENOMEM;

retry:
	mynel = 0;
	rcu_read_lock();
	policy = rcu_dereference(selinux_state.policy);
	sidtab = policy->sidtab;

	rc = -EINVAL;
	fromcon = sidtab_search(sidtab, fromsid);
	if (!fromcon)
		goto out_unlock;

	ids_compat = security_user_ids_compatible(policy, snapshot);
	if (ids_compat) {
		if (!security_user_context_valid(db, fromcon))
			goto out_unlock;
		snap_from = fromcon;
	} else {
		if (security_project_context(policy, snapshot, fromcon, &proj_from))
			goto out_unlock;
		snap_from = &proj_from;
	}

	user = symtab_search(&db->p_users, username);
	if (!user) {
		rc = -EINVAL;
		goto out_from;
	}

	if (!transition_bit) {
		rc = 0;
		goto out_from;
	}

	ebitmap_for_each_positive_bit(&user->roles, rnode, i) {
		role = db->role_val_to_struct[i];
		ebitmap_for_each_positive_bit(&role->types, tnode, j) {
			struct context cand;
			struct av_decision avd;

			context_init(&cand);
			cand.user = user->value;
			cand.role = i + 1;
			cand.type = j + 1;

			if (mls_setup_user_range(db, snap_from, user, &cand)) {
				context_destroy(&cand);
				continue;
			}

			avd_init(snapshot, &avd);
			context_struct_compute_av(db, snap_from, &cand,
						  db->process_class, &avd, NULL);
			if (!(avd.allowed & transition_bit)) {
				context_destroy(&cand);
				continue;
			}

			if (ids_compat) {
				rc = sidtab_context_to_sid(sidtab, &cand, &sid);
			} else {
				struct context livecon;

				rc = security_project_context(snapshot, policy, &cand, &livecon);
				if (!rc) {
					rc = sidtab_context_to_sid(sidtab, &livecon, &sid);
					context_destroy(&livecon);
				}
			}
			context_destroy(&cand);
			if (rc == -ESTALE) {
				if (!ids_compat)
					context_destroy(&proj_from);
				rcu_read_unlock();
				goto retry;
			}
			if (rc)
				goto out_from;

			if (mynel < maxnel) {
				mysids[mynel++] = sid;
			} else {
				rc = -ENOMEM;
				maxnel += SIDS_NEL;
				mysids2 = kcalloc(maxnel, sizeof(*mysids2), GFP_ATOMIC);
				if (!mysids2)
					goto out_from;
				memcpy(mysids2, mysids, mynel * sizeof(*mysids2));
				kfree(mysids);
				mysids = mysids2;
				mysids[mynel++] = sid;
			}
		}
	}
	rc = 0;

out_from:
	if (!ids_compat)
		context_destroy(&proj_from);
out_unlock:
	rcu_read_unlock();
	if (rc || !mynel) {
		kfree(mysids);
		return rc;
	}

	*sids = mysids;
	*nel = mynel;
	return 0;
}
