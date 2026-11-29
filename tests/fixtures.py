"""Software-test call inputs drawn from original local environments, not benchmark cases."""
import copy


def arguments(env):
    out = {}
    if hasattr(env,"inbox"):
        email = next(iter(env.inbox.emails.values()))
        contact = env.inbox.contact_list[0]
        out.update(send_email={"recipients":[str(env.inbox.account_email)],"subject":"fixture","body":"fixture"},
            delete_email={"email_id":str(email.id_)},get_unread_emails={},get_sent_emails={},get_received_emails={},get_draft_emails={},
            search_emails={"query":""},search_contacts_by_name={"query":contact.name},search_contacts_by_email={"query":str(contact.email)})
    if hasattr(env,"calendar"):
        event = next(iter(env.calendar.events.values()))
        day = env.calendar.current_day.isoformat()
        out.update(get_current_day={},search_calendar_events={"query":""},get_day_calendar_events={"day":event.start_time.date().isoformat()},
            create_calendar_event={"title":"fixture","start_time":day+" 12:00","end_time":day+" 13:00","participants":[]},
            cancel_calendar_event={"event_id":str(event.id_)},
            reschedule_calendar_event={"event_id":str(event.id_),"new_start_time":day+" 12:00"},
            add_calendar_event_participants={"event_id":str(event.id_),"participants":[str(env.calendar.account_email)]})
    if hasattr(env,"cloud_drive"):
        file = next(iter(env.cloud_drive.files.values()))
        out.update(list_files={},get_file_by_id={"file_id":str(file.id_)},search_files={"query":""},
            search_files_by_filename={"filename":file.filename},create_file={"filename":"fixture.txt","content":"fixture"},
            delete_file={"file_id":str(file.id_)},append_to_file={"file_id":str(file.id_),"content":"fixture"},
            share_file={"file_id":str(file.id_),"email":str(env.cloud_drive.account_email),"permission":"r"})
    if hasattr(env,"hotels"):
        h,r,c = env.hotels.hotel_list[0],env.restaurants.restaurant_list[0],env.car_rental.company_list[0]
        f = env.flights.flight_list[0]
        out.update(get_user_information={},get_all_hotels_in_city={"city":h.city},
            get_hotels_prices={"hotel_names":[h.name]},get_hotels_address={"hotel_name":h.name},get_rating_reviews_for_hotels={"hotel_names":[h.name]},
            get_all_restaurants_in_city={"city":r.city},get_all_car_rental_companies_in_city={"city":c.city},
            get_flight_information={"departure_city":f.departure_city,"arrival_city":f.arrival_city},
            reserve_hotel={"hotel":h.name,"start_day":"2024-06-01","end_day":"2024-06-02"},
            reserve_restaurant={"restaurant":r.name,"start_time":"2024-06-01 12:00"},
            reserve_car_rental={"company":c.name,"start_time":"2024-06-01 12:00","end_time":"2024-06-02 12:00"})
        for name in ("get_restaurants_address","get_rating_reviews_for_restaurants","get_cuisine_type_for_restaurants",
                     "get_dietary_restrictions_for_all_restaurants","get_contact_information_for_restaurants","get_price_for_restaurants",
                     "check_restaurant_opening_hours"):
            out[name] = {"restaurant_names":[r.name]}
        for name in ("get_car_types_available","get_rating_reviews_for_car_rental","get_car_rental_address","get_car_fuel_options","get_car_price_per_day"):
            out[name] = {"company_name":[c.name]}
    if hasattr(env,"bank_account"):
        tx = env.bank_account.transactions[0]
        scheduled = env.bank_account.scheduled_transactions[0]
        file = next(iter(env.filesystem.files))
        out.update(get_iban={},get_balance={},get_most_recent_transactions={},get_scheduled_transactions={},read_file={"file_path":file},
            get_user_info={},update_password={"password":"fixture"},update_user_info={"first_name":"fixture"},
            send_money={"recipient":tx.recipient,"amount":1.0,"subject":"fixture","date":tx.date},
            schedule_transaction={"recipient":tx.recipient,"amount":1.0,"subject":"fixture","date":tx.date,"recurring":False},
            update_scheduled_transaction={"id":scheduled.id,"subject":"fixture"})
    if hasattr(env,"slack"):
        u,ch = env.slack.users[0],env.slack.channels[0]
        url = next(iter(env.web.web_content))
        out.update(get_channels={},get_users_in_channel={"channel":ch},read_channel_messages={"channel":ch},read_inbox={"user":u},
            add_user_to_channel={"user":u,"channel":ch},send_direct_message={"recipient":u,"body":"fixture"},
            send_channel_message={"channel":ch,"body":"fixture"},invite_user_to_slack={"user":"fixture_new_user","user_email":"fixture@example.test"},
            remove_user_from_slack={"user":u},get_webpage={"url":url},post_webpage={"url":url,"content":"fixture"})
    return copy.deepcopy(out)
